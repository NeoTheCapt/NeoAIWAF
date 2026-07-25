// 内置种子数据：OWASP CRS 官方原版规则集（基础模板）、NeoAIWAF 精选规则集、演示应用、默认配置

import { readFileSync } from "node:fs";
import path from "node:path";
import { getSupabaseClient } from "@/storage/database/supabase-client";

/** CRS 种子记录（由 scripts/import-crs.mjs 从 OWASP CRS 官方 .conf 提取，规则文本 100% 原版） */
interface CrsSeedRule {
  rule_id: number;
  sort_order: number;
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  action: "block" | "log";
  variables: string;
  operator: string;
  pattern: string;
  sec_rule: string;
}

const CRS_RULESET_META = {
  name: "OWASP CRS 4.28 官方原版规则集",
  version: "4.28.0",
  source: "crs-official",
  description:
    "OWASP Core Rule Set 4.28.0 官方原版 SecRule 规则（REQUEST-901/913/920/930/931/932/934/941/942/949），" +
    "异常评分模型（Anomaly Scoring）运行：命中计分，阈值 5 分由 949 统一评估拦截。规则文本未经任何改写。",
};

/** SecDefaultAction 作为首条指令记录（CRS 异常评分模式语义：block 继承为 pass 计分，显式 deny 才拦截） */
const CRS_DEFAULT_ACTION_RULE: CrsSeedRule = {
  rule_id: 900001,
  sort_order: 0,
  name: "CRS Default Action (anomaly mode)",
  description: "ModSecurity 官方 modsecurity.conf-recommended 默认动作：CRS 以异常评分模式运行",
  category: "setup",
  severity: "low",
  action: "log",
  variables: "-",
  operator: "-",
  pattern: "",
  sec_rule: 'SecDefaultAction "phase:1,log,pass"\nSecDefaultAction "phase:2,log,pass"',
};

function loadCrsSeedRules(): CrsSeedRule[] {
  const file = path.resolve(process.cwd(), "crs-data", "crs-rules.json");
  const rules = JSON.parse(readFileSync(file, "utf8")) as CrsSeedRule[];
  return [CRS_DEFAULT_ACTION_RULE, ...rules];
}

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
const SEED_VERSION = "7";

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

/** 幂等 upsert CRS 官方原版规则集（含全部规则），返回规则集 id */
async function upsertCrsRuleSet(client: DbClient): Promise<string> {
  const { data: existing, error: queryError } = await client
    .from("rule_sets")
    .select("id")
    .eq("source", CRS_RULESET_META.source)
    .limit(1)
    .maybeSingle();
  if (queryError) throw new Error(`查询 CRS 规则集失败: ${queryError.message}`);

  let ruleSetId: string;
  if (existing) {
    ruleSetId = existing.id as string;
    const { error } = await client
      .from("rule_sets")
      .update({
        name: CRS_RULESET_META.name,
        version: CRS_RULESET_META.version,
        description: CRS_RULESET_META.description,
        is_default: true,
        status: "active",
      })
      .eq("id", ruleSetId);
    if (error) throw new Error(`更新 CRS 规则集失败: ${error.message}`);
  } else {
    const { data, error } = await client
      .from("rule_sets")
      .insert({
        name: CRS_RULESET_META.name,
        version: CRS_RULESET_META.version,
        source: CRS_RULESET_META.source,
        description: CRS_RULESET_META.description,
        status: "active",
        is_default: true,
      })
      .select("id")
      .single();
    if (error) throw new Error(`创建 CRS 规则集失败: ${error.message}`);
    ruleSetId = data.id as string;
  }

  // 手写精选集让出默认位（保留作为精简可选模板）
  const { error: demoteError } = await client
    .from("rule_sets")
    .update({ is_default: false })
    .eq("source", "builtin")
    .eq("is_default", true);
  if (demoteError) throw new Error(`调整默认规则集失败: ${demoteError.message}`);

  const rows = loadCrsSeedRules().map((r) => ({
    rule_set_id: ruleSetId,
    rule_id: r.rule_id,
    sort_order: r.sort_order,
    name: r.name,
    description: r.description,
    category: r.category,
    severity: r.severity,
    action: r.action,
    enabled: true,
    variables: r.variables,
    operator: r.operator,
    pattern: r.pattern,
    sec_rule: r.sec_rule,
  }));
  // 分批 upsert（单批过大易触发请求体限制）
  for (let i = 0; i < rows.length; i += 100) {
    const batch = rows.slice(i, i + 100);
    const { error } = await client
      .from("waf_rules")
      .upsert(batch, { onConflict: "rule_set_id,rule_id" });
    if (error) throw new Error(`插入 CRS 规则失败(批次 ${i / 100 + 1}): ${error.message}`);
  }
  return ruleSetId;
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
    // CRS 官方原版规则集（基础规则模板），幂等重铺
    const crsRuleSetId = await upsertCrsRuleSet(client);
    // 同步演示应用的独立域名与下游地址（架构升级：独立网关 + 独立上游），并切换到 CRS 规则集
    const { error: demoError } = await client
      .from("protected_apps")
      .update({
        name: DEMO_APP_SEED.name,
        domain: DEMO_APP_SEED.domain,
        upstream_url: DEMO_APP_SEED.upstreamUrl,
        description: DEMO_APP_SEED.description,
        rule_set_id: crsRuleSetId,
      })
      .eq("slug", DEMO_APP_SEED.slug);
    if (demoError) throw new Error(`同步演示应用失败: ${demoError.message}`);
    await markSeedVersion(client);
    return;
  }

  // 1. NeoAIWAF 精选规则集（手写精简模板）
  const { data: builtinSet, error: setError } = await client
    .from("rule_sets")
    .insert({
      name: "NeoAIWAF 精选规则集",
      version: "1.0.0",
      source: "builtin",
      description:
        "精选核心防护规则精简模板，覆盖 SQL 注入、XSS、路径穿越、远程命令执行、扫描器识别与协议合规。适合快速上手。",
      status: "active",
      is_default: false,
    })
    .select("id")
    .single();
  if (setError) throw new Error(`创建内置规则集失败: ${setError.message}`);

  // 2. 插入手写精选规则
  await insertBuiltinRules(client, builtinSet.id);

  // 3. CRS 官方原版规则集（基础规则模板，默认）
  const crsRuleSetId = await upsertCrsRuleSet(client);

  // 4. AI 生成规则集（AI 助手创建的规则统一归集，是否参与检测由应用绑定决定）
  const { error: aiSetError } = await client.from("rule_sets").insert({
    name: "AI Generated Rules",
    version: "1.0.0",
    source: "ai",
    description: "AI 助手创建的规则统一归集于此，命名格式 AI-<rule_id>，可按创建时间排查。绑定到应用后参与检测。",
    status: "active",
    is_default: false,
  });
  if (aiSetError) throw new Error(`创建 AI 规则集失败: ${aiSetError.message}`);

  // 5. 演示应用（独立域名 + 独立下游服务端口，默认绑定 CRS 官方规则集）
  const { error: appError } = await client.from("protected_apps").insert({
    name: DEMO_APP_SEED.name,
    slug: DEMO_APP_SEED.slug,
    domain: DEMO_APP_SEED.domain,
    upstream_url: DEMO_APP_SEED.upstreamUrl,
    description: DEMO_APP_SEED.description,
    enabled: true,
    mode: "protection",
    rule_set_id: crsRuleSetId,
  });
  if (appError) throw new Error(`创建演示应用失败: ${appError.message}`);

  // 5. 平台默认配置
  const { error: settingsError } = await client.from("waf_settings").insert([
    { key: "engine_mode", value: "On" },
    { key: "paranoia_level", value: 1 },
    { key: "anomaly_threshold", value: 5 },
    { key: "ai_audit_enabled", value: true },
    { key: "log_retention_days", value: 30 },
    { key: "chat_retention_days", value: 7 },
  ]);
  if (settingsError) throw new Error(`写入默认配置失败: ${settingsError.message}`);
  await markSeedVersion(client);
}
