import { readArchive } from "./archive";
import { geoIp, maxGeoIpBytes } from "./geoip";

const url = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz";
const storageHost = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";

export function hasDownloadConfig() {
  return !!(process.env.MAXMIND_ACCOUNT_ID?.trim() && process.env.MAXMIND_LICENSE_KEY?.trim());
}

export function isStorageUrl(location: string): boolean {
  if (!URL.canParse(location)) return false;
  const destination = new URL(location);
  return destination.protocol === "https:" && destination.host === storageHost
    && !destination.username && !destination.password;
}

export async function installGeoIpArchive(response: Response) {
  const files = await readArchive(response,
    path => /^(?:GeoLite2-City_[0-9]+\/)?GeoLite2-City\.mmdb$/.test(path) ? "city" : null,
    maxGeoIpBytes + 2 * 1024 * 1024);
  const database = files.get("city");
  if (!database) throw new Error("下载包中没有 GeoLite2 City 数据库");
  return geoIp.db.install(database, "download");
}

/** 初始地址使用 Basic Auth，后续请求不携带认证头，不记录下载地址和响应正文。 */
export async function downloadGeoIpDb(account: unknown, license: unknown) {
  const useEnv = account == null && license == null;
  const accountId = useEnv ? process.env.MAXMIND_ACCOUNT_ID : account;
  const licenseKey = useEnv ? process.env.MAXMIND_LICENSE_KEY : license;
  if (typeof accountId !== "string" || !/^\d+$/.test(accountId.trim()) ||
      typeof licenseKey !== "string" || !licenseKey.trim()) {
    return { loaded: false, error: "请提供 MaxMind 账户 ID 和许可证密钥" };
  }
  try {
    const signal = AbortSignal.timeout(120_000);
    const auth = Buffer.from(accountId.trim() + ":" + licenseKey.trim()).toString("base64");
    let response = await fetch(url, { headers: { Authorization: "Basic " + auth }, redirect: "manual", signal });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location") ?? "";
      await response.body?.cancel();
      if (!isStorageUrl(location)) return { loaded: false, error: "MaxMind 下载来源不受信任" };
      response = await fetch(location, { redirect: "error", signal });
    }
    if (!response.ok) {
      await response.body?.cancel();
      return { loaded: false, error: "MaxMind 下载失败（HTTP " + response.status + "）" };
    }
    return await installGeoIpArchive(response);
  } catch {
    return { loaded: false, error: "下载或解析 GeoIP 数据库失败，请检查网络与下载配置" };
  }
}
