// 引擎调试脚本：直接驱动 evaluateRequest 验证 CRS 异常评分链路
import { evaluateRequest } from "../src/lib/waf/engine";
import { loadCompiledRules } from "../src/lib/waf/store";
import type { WafRequestContext } from "../src/lib/waf/types";

async function main() {
  const appId = process.argv[2];
  if (!appId) {
    console.error("用法: tsx scripts/debug-engine.ts <appId> [uri]");
    process.exit(1);
  }
  const uri = process.argv[3] ?? "/api/products?q=1%27%20OR%20%271%27%3D%271";
  const compiled = await loadCompiledRules(appId);
  console.log(`规则链: ${compiled.ruleChains.length} 条, 解析错误: ${compiled.errors.length}, defaultAction: ${compiled.defaultAction}`);
  if (compiled.errors.length > 0) {
    console.log("错误样例:", compiled.errors.slice(0, 5));
  }
  const u = new URL(`http://localhost${uri}`);
  const ctx: WafRequestContext = {
    method: "GET",
    requestUri: uri,
    path: u.pathname,
    queryString: u.search.slice(1),
    args: Object.fromEntries(
      [...u.searchParams.entries()].map(([k, v]) => [k, [v]])
    ),
    headers: { "user-agent": "curl/8.5.0", host: "demo-shop.neoaiwaf.local" },
    cookies: {},
    bodyText: "",
    remoteAddr: "127.0.0.1",
    tx: {},
  };
  const result = evaluateRequest(ctx, compiled.ruleChains, compiled.defaultAction);
  console.log("blocked:", result.blocked, "| status:", result.status);
  console.log("命中规则:", result.matches.length);
  for (const m of result.matches) {
    console.log(`  [${m.ruleId}] ${m.msg} | ${m.variable} => ${m.matchedValue?.slice(0, 60)} | action=${m.action}`);
  }
  console.log("TX 分数:", Object.fromEntries(
    Object.entries(ctx.tx).filter(([k]) => k.includes("score") || k.includes("threshold") || k.includes("paranoia"))
  ));
}
main().catch((e) => { console.error(e); process.exit(1); });
