// GeoIP 数据库加载与解析模块
// 支持 MaxMind GeoLite2 .mmdb 格式
// 三种数据库来源：env 路径 / API 上传 / license key 自动下载

import maxmind, { type Reader, type CityResponse } from "maxmind";
import { existsSync, mkdirSync, writeFileSync, statSync, unlinkSync } from "fs";
import { join, dirname } from "path";
import { spawn } from "child_process";
import type { GeoIpInfo } from "@/storage/database/shared/schema";

/** GeoIP 数据库默认存储目录 */
function getGeoIpDir(): string {
  // 优先使用 WAF_GEOIP_DB_PATH 的目录，否则默认 data/geoip
  const envPath = process.env.WAF_GEOIP_DB_PATH;
  if (envPath) return dirname(envPath);
  return join(process.env.COZE_WORKSPACE_PATH || "/workspace/projects", "data", "geoip");
}

/** GeoIP 数据库文件路径 */
function getGeoIpDbPath(): string {
  const envPath = process.env.WAF_GEOIP_DB_PATH;
  if (envPath) return envPath;
  return join(getGeoIpDir(), "GeoLite2-City.mmdb");
}

let reader: Reader<CityResponse> | null = null;
let dbLoadedAt: Date | null = null;
let dbFileSize: number = 0;
let dbSource: string = "none"; // env | upload | download | none
let dbPath: string = getGeoIpDbPath();

/** 初始化/重新加载 GeoIP 数据库（异步，带竞态保护） */
let loadingPromise: Promise<{ loaded: boolean; source: string; path: string; error?: string }> | null = null;

export function reloadGeoIpDb(): Promise<{ loaded: boolean; source: string; path: string; error?: string }> {
  // 防止并发调用导致重复加载
  if (loadingPromise) return loadingPromise;
  loadingPromise = doReload().finally(() => { loadingPromise = null; });
  return loadingPromise;
}

async function doReload(): Promise<{ loaded: boolean; source: string; path: string; error?: string }> {
  dbPath = getGeoIpDbPath();
  try {
    if (!existsSync(dbPath)) {
      reader = null;
      dbLoadedAt = null;
      dbFileSize = 0;
      dbSource = "none";
      return { loaded: false, source: "none", path: dbPath };
    }
    // 异步打开 mmdb 文件
    const newReader = await maxmind.open<CityResponse>(dbPath);
    reader = newReader;
    dbLoadedAt = new Date();
    const stat = statSync(dbPath);
    dbFileSize = stat.size;
    dbSource = process.env.WAF_GEOIP_DB_PATH ? "env" : "upload";
    console.log(`[geoip] 数据库已加载: ${dbPath} (${(dbFileSize / 1024 / 1024).toFixed(1)}MB)`);
    return { loaded: true, source: dbSource, path: dbPath };
  } catch (err) {
    reader = null;
    dbLoadedAt = null;
    dbFileSize = 0;
    dbSource = "none";
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[geoip] 数据库加载失败: ${msg}`);
    return { loaded: false, source: "none", path: dbPath, error: msg };
  }
}

/** 同步获取 reader（如果已加载） */
function getReader(): Reader<CityResponse> | null {
  return reader;
}

/** 解析 IP 地址的地理位置信息 */
export function lookupGeoIp(ip: string): GeoIpInfo | null {
  const r = getReader();
  if (!r) return null;
  try {
    const result = r.get(ip);
    if (!result) return null;
    const country = result.country?.iso_code ?? "";
    const names = result.country?.names;
    const countryName = names?.["zh-CN"] ?? names?.en ?? "";
    const cityNames = result.city?.names;
    const cityName = cityNames?.["zh-CN"] ?? cityNames?.en ?? undefined;
    const latitude = result.location?.latitude;
    const longitude = result.location?.longitude;
    if (!country) return null;
    return {
      country_code: country,
      country_name: countryName,
      city_name: cityName,
      latitude,
      longitude,
    };
  } catch {
    return null;
  }
}

/** 获取 GeoIP 数据库状态 */
export function getGeoIpStatus(): {
  loaded: boolean;
  source: string;
  path: string;
  loadedAt: string | null;
  fileSize: number;
} {
  return {
    loaded: reader !== null,
    source: dbSource,
    path: dbPath,
    loadedAt: dbLoadedAt?.toISOString() ?? null,
    fileSize: dbFileSize,
  };
}

/** MaxMind .mmdb 文件魔数校验（前 4 字节） */
const MMDB_MAGIC = Buffer.from([0x4d, 0x4d, 0x44, 0x42]); // "MMDB"

/** 保存上传的数据库文件并重载 */
export async function saveUploadedDb(buffer: Buffer): Promise<{ loaded: boolean; error?: string }> {
  // 文件大小限制：200MB
  const MAX_DB_SIZE = 200 * 1024 * 1024;
  if (buffer.length > MAX_DB_SIZE) {
    return { loaded: false, error: `文件超过 200MB 限制（当前 ${(buffer.length / 1024 / 1024).toFixed(1)}MB）` };
  }
  if (buffer.length < 100) {
    return { loaded: false, error: "文件过小，不是有效的 MaxMind 数据库" };
  }
  // 校验 MMDB 文件格式（magic bytes 或 metadata marker）
  // GeoLite2 .mmdb 文件的二进制标记在文件末尾包含 \xab\xcd\xef MaxMind.com
  const tail = buffer.subarray(Math.max(0, buffer.length - 32));
  const hasMarker = tail.includes("MaxMind.com") || tail.includes("\xab\xcd\xef");
  const hasMagic = buffer.subarray(0, 4).equals(MMDB_MAGIC);
  if (!hasMarker && !hasMagic) {
    return { loaded: false, error: "文件格式不正确，请上传有效的 MaxMind .mmdb 数据库文件" };
  }

  const path = getGeoIpDbPath();
  try {
    const dir = getGeoIpDir();
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    writeFileSync(path, buffer);
    const result = await reloadGeoIpDb();
    if (result.loaded) {
      dbSource = "upload";
      return { loaded: true };
    }
    return { loaded: false, error: result.error };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { loaded: false, error: msg };
  }
}

/** 使用 MaxMind license key 自动下载数据库 */
export async function downloadGeoIpDb(licenseKey: string): Promise<{ loaded: boolean; error?: string }> {
  const path = getGeoIpDbPath();
  const dir = getGeoIpDir();
  try {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

    const downloadUrl = `https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=${encodeURIComponent(licenseKey)}&suffix=tar.gz`;

    console.log("[geoip] 开始下载 GeoLite2-City 数据库...");
    const resp = await fetch(downloadUrl);
    if (!resp.ok) {
      const body = await resp.text().catch(() => "");
      return { loaded: false, error: `下载失败 HTTP ${resp.status}: ${body.slice(0, 200)}` };
    }

    const tarball = Buffer.from(await resp.arrayBuffer());
    const tmpTar = join(dir, "geoip-download.tar.gz");
    writeFileSync(tmpTar, tarball);

    // 解压 tar.gz，提取 .mmdb 文件
    await new Promise<void>((resolve, reject) => {
      const proc = spawn("tar", ["xzf", tmpTar, "--strip-components=1", "-C", dir, "--wildcards", "*.mmdb"], {
        stdio: ["ignore", "ignore", "pipe"],
      });
      let stderr = "";
      proc.stderr?.on("data", (d: Buffer) => { stderr += d.toString(); });
      proc.on("error", reject);
      proc.on("close", (code: number | null) => {
        if (code !== 0) reject(new Error(`tar 解压失败(code=${code}): ${stderr}`));
        else resolve();
      });
    });

    // 清理 tarball
    try { unlinkSync(tmpTar); } catch { /* ignore */ }

    const result = await reloadGeoIpDb();
    if (result.loaded) {
      dbSource = "download";
      console.log("[geoip] 数据库下载并加载成功");
      return { loaded: true };
    }
    return { loaded: false, error: result.error ?? "下载后加载失败" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[geoip] 下载失败: ${msg}`);
    return { loaded: false, error: msg };
  }
}

// 模块加载时自动初始化（异步，不阻塞）
reloadGeoIpDb().catch((err) => {
  console.error(`[geoip] 初始化失败: ${err instanceof Error ? err.message : String(err)}`);
});
