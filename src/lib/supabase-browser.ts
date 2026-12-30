import { createClient } from "@supabase/supabase-js";

/** 配置由根组件加载一次，登录页和会话监听共用同一个实例。 */
export async function loadSupabaseBrowserClient(signal: AbortSignal) {
  const response = await fetch("/api/supabase-config", {
    cache: "no-store",
    mode: "same-origin",
    signal,
  });
  if (!response.ok) throw new Error("获取登录配置失败");
  const config = await response.json();
  if (typeof config?.url !== "string" || !config.url || typeof config.anonKey !== "string" || !config.anonKey) {
    throw new Error("登录配置不完整");
  }
  signal.throwIfAborted();
  return createClient(config.url, config.anonKey, {
    db: { timeout: 60_000 },
    auth: { autoRefreshToken: true, persistSession: true },
  });
}
