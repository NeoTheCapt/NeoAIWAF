import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { Reader, type CityResponse } from "maxmind";
import type { GeoIpInfo } from "@/storage/database/shared/schema";

export const maxGeoIpBytes = 100 * 1024 * 1024;
type Source = "env" | "local" | "upload" | "download";
type LoadResult = { loaded: true } | { loaded: false; error: string };
type ActiveDb = {
  reader: Reader<CityResponse>;
  source: Source;
  fileSize: number;
  loadedAt: string;
  builtAt: string;
};

function parseDatabase(data: Buffer, source: Source): ActiveDb {
  const reader = new Reader<CityResponse>(data);
  const { databaseType, buildEpoch } = reader.metadata;
  if (!/^(GeoLite2|GeoIP2)-City(?:-|$)/.test(databaseType)) throw new Error("需要 MaxMind City 数据库");
  return { reader, source, fileSize: data.length, loadedAt: new Date().toISOString(), builtAt: buildEpoch.toISOString() };
}

/** 读取始终使用最近一次成功加载的数据库。更新在同一目录内原子替换文件。 */
export class GeoIpDatabase {
  private active: ActiveDb | null = null;
  private loading: Promise<LoadResult> | null = null;

  constructor(private readonly path: string, private readonly source: "env" | "local" = "local") {}

  status() {
    const db = this.active;
    return {
      loaded: !!db,
      source: db?.source ?? "none" as const,
      path: this.path,
      loadedAt: db?.loadedAt ?? null,
      builtAt: db?.builtAt ?? null,
      fileSize: db?.fileSize ?? 0,
    };
  }

  lookup(ip: string): GeoIpInfo | null {
    if (!this.active) return null;
    try {
      const result = this.active.reader.get(ip);
      if (!result?.country?.iso_code) return null;
      const names = result.country.names;
      const city = result.city?.names;
      return {
        country_code: result.country.iso_code,
        country_name: names?.["zh-CN"] ?? names?.en ?? "",
        city_name: city?.["zh-CN"] ?? city?.en,
        latitude: result.location?.latitude,
        longitude: result.location?.longitude,
      };
    } catch {
      return null;
    }
  }

  reload(): Promise<LoadResult> {
    if (!this.loading) {
      this.loading = this.readCurrent().finally(() => { this.loading = null; });
    }
    return this.loading;
  }

  private async readCurrent(): Promise<LoadResult> {
    try {
      const data = await readFile(this.path);
      this.active = parseDatabase(data, this.source);
      return { loaded: true };
    } catch (err) {
      const missing = (err as NodeJS.ErrnoException).code === "ENOENT";
      return { loaded: false, error: missing ? "未找到 GeoIP 数据库" : "无法读取有效的 MaxMind City 数据库" };
    }
  }

  async install(data: Buffer, source: "upload" | "download"): Promise<LoadResult> {
    if (data.length > maxGeoIpBytes) return { loaded: false, error: "数据库文件超过 100 MiB 限制" };
    // 与启动加载及其他上传串行提交，防止旧的异步加载结果覆盖新数据库。
    while (this.loading) await this.loading;
    this.loading = this.replace(data, source).finally(() => { this.loading = null; });
    return this.loading;
  }

  private async replace(data: Buffer, source: "upload" | "download"): Promise<LoadResult> {
    let next: ActiveDb;
    try {
      next = parseDatabase(data, source);
    } catch {
      return { loaded: false, error: "请提供有效的 GeoLite2 或 GeoIP2 City 数据库" };
    }
    const staged = this.path + "." + randomUUID() + ".tmp";
    try {
      await mkdir(dirname(this.path), { recursive: true });
      await writeFile(staged, data, { flag: "wx", mode: 0o600 });
      await rename(staged, this.path);
      this.active = next;
      return { loaded: true };
    } catch {
      await unlink(staged).catch(() => undefined);
      return { loaded: false, error: "无法保存 GeoIP 数据库，请检查目录写入权限" };
    }
  }
}

// 自定义 server 和 Next 路由分别打包，在同一进程内使用同一份数据库和更新状态。
const key = Symbol.for("neoaiwaf.geoIpDatabase");
const shared = globalThis as typeof globalThis & { [key]?: { db: GeoIpDatabase; ready: Promise<LoadResult> } };

function initialize() {
  const configured = process.env.WAF_GEOIP_DB_PATH;
  const file = configured || join(process.env.COZE_WORKSPACE_PATH || process.cwd(), "data", "geoip", "GeoLite2-City.mmdb");
  const db = new GeoIpDatabase(file, configured ? "env" : "local");
  return { db, ready: db.reload() };
}

export const geoIp = shared[key] ??= initialize();
export type GeoIpStatus = ReturnType<GeoIpDatabase["status"]>;
export const lookupGeoIp = (ip: string) => geoIp.db.lookup(ip);
