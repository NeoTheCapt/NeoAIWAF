// 系统拓扑信息：管理后台 / WAF 网关 / 演示业务站点的入口地址

import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** 从当前域名推导指定端口对应的公网入口（域名模式：<id>-<port>.host，id 段可能已带 -port 后缀） */
function deriveUrlForPort(baseDomain: string, port: number): string | null {
  try {
    const url = new URL(baseDomain);
    const dot = url.hostname.indexOf(".");
    if (dot <= 0) return null;
    const firstLabel = url.hostname.slice(0, dot).replace(/-\d+$/, "");
    const suffix = url.hostname.slice(dot);
    return `${url.protocol}//${firstLabel}-${port}${suffix}`;
  } catch {
    return null;
  }
}

export async function GET() {
  try {
    const gatewayPort = Number(process.env.WAF_GATEWAY_PORT || 5100);
    const demoPort = Number(process.env.WAF_DEMO_PORT || 5200);
    const adminPort = Number(process.env.DEPLOY_RUN_PORT || 5000);
    const adminDomain = process.env.COZE_PROJECT_DOMAIN_DEFAULT ?? "";

    const gatewayUrl = adminDomain
      ? (deriveUrlForPort(adminDomain, gatewayPort) ?? `http://127.0.0.1:${gatewayPort}`)
      : `http://127.0.0.1:${gatewayPort}`;

    return ok({
      admin_console: {
        port: adminPort,
        url: adminDomain
          ? (deriveUrlForPort(adminDomain, adminPort) ?? adminDomain)
          : `http://127.0.0.1:${adminPort}`,
        role: "WAF 管理后台",
      },
      gateway: {
        port: gatewayPort,
        url: gatewayUrl,
        role: "WAF 反向代理网关（业务流量独立入口）",
      },
      demo_upstream: {
        port: demoPort,
        role: "演示业务站点（内部下游，不直接对外）",
      },
    });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}
