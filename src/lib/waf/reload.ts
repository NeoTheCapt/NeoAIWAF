// 网关热生效触发器：管理端变更应用/规则/规则集/设置后调用，
// 通过回环请求网关 /__waf/reload 立即失效网关进程内缓存。
// 失败不影响主流程（网关仍有 15s TTL 兜底，最终一致）。

const RELOAD_TIMEOUT_MS = 3000;

export async function triggerGatewayReload(reason: string): Promise<void> {
  const gatewayPort = process.env.WAF_GATEWAY_PORT || "5100";
  const url = `http://127.0.0.1:${gatewayPort}/__waf/reload`;
  try {
    const token = process.env.WAF_INTERNAL_TOKEN;
    const response = await fetch(url, {
      method: "POST",
      signal: AbortSignal.timeout(RELOAD_TIMEOUT_MS),
      redirect: "error",
      headers: token ? { "x-waf-internal-token": token } : {},
    });
    await response.body?.cancel();
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
  } catch (err) {
    console.warn(
      `[waf-reload] 网关缓存刷新失败（${reason}），将在缓存 TTL 后自动生效: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}
