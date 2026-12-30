const publicPaths = new Set(["/api/supabase-config", "/api/auth/session", "/api/auth/event"]);

/** 公开的是具体接口，不能连带放行同前缀的其他路径。 */
export function isPublicApi(pathname: string): boolean {
  return publicPaths.has(pathname.replace(/\/$/, ""));
}

export function isConsoleApi(input: RequestInfo | URL, origin: string, base: string): boolean {
  const address = input instanceof Request ? input.url : input;
  const url = new URL(address, base);
  return url.origin === origin && url.pathname.startsWith("/api/") && !isPublicApi(url.pathname);
}
