// WAF 拦截页（独立网关与管理后台共用）
// 支持自定义 HTML 模板，模板变量：{{request_id}} {{rule_id}} {{rule_name}} {{timestamp}} {{status_code}} {{app_name}}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/** 默认 403 拦截页模板 */
const DEFAULT_BLOCK_HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>403 — Request Blocked</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b10;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .card{max-width:560px;padding:40px;border:1px solid rgba(251,77,109,.35);background:#0c131b;border-radius:10px}
  .code{font-size:42px;font-weight:700;color:#fb4d6d;letter-spacing:2px}
  h1{font-size:18px;margin:12px 0 8px}
  p{color:#8b98a9;font-size:13px;line-height:1.8;margin:6px 0}
  .meta{margin-top:20px;padding-top:16px;border-top:1px solid rgba(148,163,184,.12);font-size:11px;color:#5c6b7e;word-break:break-all}
  .brand{color:#2dd4bf}
</style>
</head>
<body>
  <div class="card">
    <div class="code">403</div>
    <h1>请求已被 Web 应用防火墙拦截</h1>
    <p>命中防护规则：{{rule_line}}</p>
    <p>您的请求被识别为潜在攻击行为。如确认为误判，请联系站点安全管理员并提供请求 ID。</p>
    <div class="meta">Request-ID: {{request_id}}<br/>Protected by <span class="brand">NeoAIWAF</span></div>
  </div>
</body>
</html>`;

/** 默认 503 维护模式页面模板 */
const DEFAULT_MAINTENANCE_HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>503 — Maintenance</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b10;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .card{max-width:560px;padding:40px;border:1px solid rgba(251,191,36,.35);background:#0c131b;border-radius:10px}
  .code{font-size:42px;font-weight:700;color:#fbbf24;letter-spacing:2px}
  h1{font-size:18px;margin:12px 0 8px}
  p{color:#8b98a9;font-size:13px;line-height:1.8;margin:6px 0}
  .meta{margin-top:20px;padding-top:16px;border-top:1px solid rgba(148,163,184,.12);font-size:11px;color:#5c6b7e;word-break:break-all}
  .brand{color:#2dd4bf}
</style>
</head>
<body>
  <div class="card">
    <div class="code">503</div>
    <h1>应用维护中</h1>
    <p>{{app_name}} 当前处于维护模式，暂时无法访问。请稍后再试。</p>
    <div class="meta">Protected by <span class="brand">NeoAIWAF</span></div>
  </div>
</body>
</html>`;

/** 用模板变量替换生成最终 HTML */
function renderTemplate(template: string, vars: Record<string, string>): string {
  let result = template;
  for (const [key, value] of Object.entries(vars)) {
    result = result.replaceAll(`{{${key}}}`, value);
  }
  return result;
}

/**
 * 渲染 403 拦截页。
 * @param customTemplate 自定义 HTML 模板（空值用内置默认），支持变量：{{request_id}} {{rule_id}} {{rule_name}} {{rule_line}} {{timestamp}} {{status_code}}
 */
export function blockPage(
  requestId: string,
  ruleName: string,
  ruleId: number | null,
  customTemplate?: string,
): string {
  const safeName = escapeHtml(ruleName);
  const safeId = escapeHtml(requestId);
  const ruleLine = ruleId != null ? `<b>#${ruleId} ${safeName}</b>` : `<b>${safeName}</b>`;
  const vars: Record<string, string> = {
    request_id: safeId,
    rule_id: ruleId != null ? String(ruleId) : "",
    rule_name: safeName,
    rule_line: ruleLine,
    timestamp: new Date().toISOString(),
    status_code: "403",
  };
  return renderTemplate(customTemplate || DEFAULT_BLOCK_HTML, vars);
}

/**
 * 渲染 503 维护模式页面。
 * @param appName 应用名称
 * @param customTemplate 自定义 HTML 模板（空值用内置默认），支持变量：{{app_name}} {{timestamp}} {{status_code}}
 */
export function maintenancePage(appName: string, customTemplate?: string): string {
  const vars: Record<string, string> = {
    app_name: escapeHtml(appName),
    timestamp: new Date().toISOString(),
    status_code: "503",
  };
  return renderTemplate(customTemplate || DEFAULT_MAINTENANCE_HTML, vars);
}
