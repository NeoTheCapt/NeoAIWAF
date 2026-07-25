// 内置种子数据：OWASP CRS 风格精选规则集、演示应用、默认配置

import { getSupabaseClient } from "@/storage/database/supabase-client";

interface SeedRule {
  ruleId: number;
  name: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  action: "block" | "log";
  variables: string;
  operator: string;
  pattern: string;
  transforms: string[];
}

/** 将 pattern 嵌入双引号字符串：按 ModSecurity 规范转义 \ 与 " */
function escapeQuoted(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildSecRule(rule: SeedRule): string {
  const opPart = rule.pattern
    ? `${rule.operator} ${escapeQuoted(rule.pattern)}`
    : rule.operator;
  const tActions = rule.transforms.map((t) => `t:${t}`).join(",");
  const msg = rule.name.replace(/['"]/g, "");
  return `SecRule ${rule.variables} "${opPart}" "id:${rule.ruleId},phase:2,${rule.action === "block" ? "deny" : "pass"},status:403,msg:'${msg}',severity:'${rule.severity.toUpperCase()}',tag:'${rule.category}',${tActions}${rule.action === "log" ? ",log" : ""}"`;
}

const SEED_RULES: SeedRule[] = [
  // ---- SQL 注入 ----
  {
    ruleId: 942001,
    name: "SQL Injection: UNION SELECT",
    category: "sqli",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\bunion\b[\s/\*]*(\ball\b[\s/\*]*)?\bselect\b`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 942002,
    name: "SQL Injection: boolean tautology",
    category: "sqli",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`('|")\s*(or|and)\s+[\w'"]+\s*(=|like|<|>)`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 942003,
    name: "SQL Injection: comment / statement stacking",
    category: "sqli",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`;\s*(drop|delete|insert|update)\b|(--|#|/\*)\s*$`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 942004,
    name: "SQL Injection: time-based delay",
    category: "sqli",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\b(sleep|benchmark|pg_sleep|waitfor)\s*\(`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 942005,
    name: "SQL Injection: information_schema / file read",
    category: "sqli",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\binformation_schema\b|\bload_file\s*\(|\binto\s+(out|dump)file\b`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 942100,
    name: "SQL Injection heuristic detection",
    category: "sqli",
    severity: "high",
    action: "log",
    variables: "ARGS",
    operator: "@detectSQLi",
    pattern: "",
    transforms: ["none", "urlDecode"],
  },
  // ---- XSS ----
  {
    ruleId: 941001,
    name: "XSS: script tag injection",
    category: "xss",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`<\s*(script|iframe|object|embed|svg)\b[^>]*>`,
    transforms: ["none", "urlDecode", "htmlEntityDecode", "lowercase"],
  },
  {
    ruleId: 941002,
    name: "XSS: event handler injection",
    category: "xss",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\bon(error|load|focus|blur|click|mouseover|submit|change)\s*=`,
    transforms: ["none", "urlDecode", "htmlEntityDecode", "lowercase"],
  },
  {
    ruleId: 941003,
    name: "XSS: javascript/data URI scheme",
    category: "xss",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`(javascript|vbscript)\s*:|data\s*:\s*text/html`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 941100,
    name: "XSS heuristic detection",
    category: "xss",
    severity: "medium",
    action: "log",
    variables: "ARGS",
    operator: "@detectXSS",
    pattern: "",
    transforms: ["none", "urlDecode", "htmlEntityDecode"],
  },
  // ---- 路径穿越 / 文件包含 ----
  {
    ruleId: 930001,
    name: "Path Traversal: dot-dot-slash",
    category: "lfi",
    severity: "critical",
    action: "block",
    variables: "REQUEST_URI|ARGS",
    operator: "@rx",
    pattern: String.raw`\.\.(/|\\)`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 930002,
    name: "LFI: sensitive file access",
    category: "lfi",
    severity: "critical",
    action: "block",
    variables: "REQUEST_URI|ARGS",
    operator: "@rx",
    pattern: String.raw`/(etc/passwd|etc/shadow|boot\.ini|win\.ini)|windows\\system32`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 930003,
    name: "RFI/LFI: wrapper scheme abuse",
    category: "rfi",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\b(php|glob|expect|zip)://`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  // ---- 远程命令执行 ----
  {
    ruleId: 932001,
    name: "RCE: shell command chaining",
    category: "rce",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`(;|\||&&|\|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|chmod|rm)\b`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 932002,
    name: "RCE: command substitution",
    category: "rce",
    severity: "critical",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: "\\$\\(|`[^`]*`",
    transforms: ["none", "urlDecode", "lowercase"],
  },
  {
    ruleId: 932003,
    name: "RCE: shell executable reference",
    category: "rce",
    severity: "high",
    action: "block",
    variables: "ARGS",
    operator: "@rx",
    pattern: String.raw`\b(cmd\.exe|powershell|/bin/(ba|z)?sh)\b`,
    transforms: ["none", "urlDecode", "lowercase"],
  },
  // ---- 扫描器识别 ----
  {
    ruleId: 913001,
    name: "Scanner / attack tool user-agent",
    category: "scanner",
    severity: "high",
    action: "block",
    variables: "REQUEST_HEADERS:User-Agent",
    operator: "@pm",
    pattern: "sqlmap nikto nmap masscan nessus acunetix wpscan dirbuster hydra metasploit nuclei zgrab",
    transforms: ["none"],
  },
  // ---- 协议合规 ----
  {
    ruleId: 920001,
    name: "HTTP method not allowed",
    category: "protocol",
    severity: "medium",
    action: "block",
    variables: "REQUEST_METHOD",
    operator: "@rx",
    pattern: "^(TRACE|TRACK|DEBUG|CONNECT|PROPFIND)$",
    transforms: ["none"],
  },
];

// 种子版本：内置规则修复或扩充时递增，触发已有环境重铺内置规则
const SEED_VERSION = "6";

/** 演示应用种子定义（独立域名 + 独立下游反代端口） */
export const DEMO_APP_SEED = {
  name: "DemoShop 演示商城",
  slug: "demo",
  domain: "demo-shop.neoaiwaf.local",
  upstreamUrl: `http://127.0.0.1:${process.env.WAF_DEMO_PORT || 5200}`,
  description: "独立部署的演示业务站点（下游上游服务），经 WAF 网关按域名/slug 接入。",
};

let seedPromise: Promise<void> | null = null;

/** 幂等种子初始化：空库全量初始化；已有库按版本重铺内置规则 */
export function ensureSeed(): Promise<void> {
  if (!seedPromise) {
    seedPromise = doSeed().catch((err) => {
      seedPromise = null;
      throw err;
    });
  }
  return seedPromise;
}

type DbClient = ReturnType<typeof getSupabaseClient>;

async function insertBuiltinRules(client: DbClient, ruleSetId: string): Promise<void> {
  const ruleRows = SEED_RULES.map((r) => ({
    rule_set_id: ruleSetId,
    rule_id: r.ruleId,
    name: r.name,
    description: null,
    category: r.category,
    severity: r.severity,
    action: r.action,
    enabled: true,
    variables: r.variables,
    operator: r.operator,
    pattern: r.pattern,
    sec_rule: buildSecRule(r),
  }));
  // 幂等 upsert：依赖 (rule_set_id, rule_id) 唯一约束，重复种子/并发种子不会产生重复规则
  const { error } = await client
    .from("waf_rules")
    .upsert(ruleRows, { onConflict: "rule_set_id,rule_id" });
  if (error) throw new Error(`插入内置规则失败: ${error.message}`);
}

async function markSeedVersion(client: DbClient): Promise<void> {
  const { error } = await client.from("waf_settings").upsert(
    { key: "seed_version", value: SEED_VERSION, updated_at: new Date().toISOString() },
    { onConflict: "key" }
  );
  if (error) throw new Error(`写入种子版本失败: ${error.message}`);
}

async function doSeed(): Promise<void> {
  const client = getSupabaseClient();
  const { count, error } = await client
    .from("rule_sets")
    .select("id", { count: "exact", head: true });
  if (error) throw new Error(`检查规则集失败: ${error.message}`);

  if ((count ?? 0) > 0) {
    // 已有环境：仅当种子版本落后时重铺内置规则集
    const { data: versionRow } = await client
      .from("waf_settings")
      .select("value")
      .eq("key", "seed_version")
      .maybeSingle();
    if (String(versionRow?.value ?? "") === SEED_VERSION) return;

    const { data: builtinSet, error: setQueryError } = await client
      .from("rule_sets")
      .select("id")
      .eq("source", "builtin")
      .eq("is_default", true)
      .limit(1)
      .maybeSingle();
    if (setQueryError) throw new Error(`查询内置规则集失败: ${setQueryError.message}`);
    if (builtinSet) {
      // 直接幂等 upsert（不先删除，避免并发种子造成防护空窗与重复数据）
      await insertBuiltinRules(client, builtinSet.id);
    }
    // 同步演示应用的独立域名与下游地址（架构升级：独立网关 + 独立上游）
    const { error: demoError } = await client
      .from("protected_apps")
      .update({
        name: DEMO_APP_SEED.name,
        domain: DEMO_APP_SEED.domain,
        upstream_url: DEMO_APP_SEED.upstreamUrl,
        description: DEMO_APP_SEED.description,
      })
      .eq("slug", DEMO_APP_SEED.slug);
    if (demoError) throw new Error(`同步演示应用失败: ${demoError.message}`);
    await markSeedVersion(client);
    return;
  }

  // 1. 内置规则集
  const { data: builtinSet, error: setError } = await client
    .from("rule_sets")
    .insert({
      name: "OWASP Core Ruleset (Curated)",
      version: "1.0.0",
      source: "builtin",
      description:
        "精选 OWASP CRS 风格核心防护规则，覆盖 SQL 注入、XSS、路径穿越、远程命令执行、扫描器识别与协议合规。",
      status: "active",
      is_default: true,
    })
    .select("id")
    .single();
  if (setError) throw new Error(`创建内置规则集失败: ${setError.message}`);

  // 2. 插入内置规则
  await insertBuiltinRules(client, builtinSet.id);

  // 3. AI 生成规则集（草稿）
  const { error: aiSetError } = await client.from("rule_sets").insert({
    name: "AI Generated Rules",
    version: "0.1.0",
    source: "ai",
    description: "由 AI 规则生成器产出的候选规则集合，验证后可激活使用。",
    status: "draft",
    is_default: false,
  });
  if (aiSetError) throw new Error(`创建 AI 规则集失败: ${aiSetError.message}`);

  // 4. 演示应用（独立域名 + 独立下游服务端口）
  const { error: appError } = await client.from("protected_apps").insert({
    name: DEMO_APP_SEED.name,
    slug: DEMO_APP_SEED.slug,
    domain: DEMO_APP_SEED.domain,
    upstream_url: DEMO_APP_SEED.upstreamUrl,
    description: DEMO_APP_SEED.description,
    enabled: true,
    mode: "protection",
    rule_set_id: builtinSet.id,
  });
  if (appError) throw new Error(`创建演示应用失败: ${appError.message}`);

  // 5. 平台默认配置
  const { error: settingsError } = await client.from("waf_settings").insert([
    { key: "engine_mode", value: "On" },
    { key: "paranoia_level", value: 1 },
    { key: "anomaly_threshold", value: 5 },
    { key: "ai_audit_enabled", value: true },
    { key: "log_retention_days", value: 30 },
  ]);
  if (settingsError) throw new Error(`写入默认配置失败: ${settingsError.message}`);
  await markSeedVersion(client);
}
