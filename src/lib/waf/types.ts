// WAF 引擎核心类型定义（ModSecurity SecRule 子集）

export type Severity = "critical" | "high" | "medium" | "low";
export type RuleAction = "block" | "log";
export type LogAction = "blocked" | "passed" | "detected";

/** 解析后的单条 SecRule */
export interface ParsedRule {
  raw: string;
  ruleId: number;
  variables: RuleVariable[];
  operator: string; // 如 @rx / @pm / @contains / @detectSQLi
  operatorArg: string;
  negated: boolean;
  msg: string;
  severity: Severity;
  action: RuleAction;
  status: number;
  tags: string[];
  transformations: string[];
  chain: boolean;
  log: boolean;
  phase: number;
}

export interface RuleVariable {
  collection: string; // ARGS / REQUEST_HEADERS / REQUEST_BODY ...
  key?: string; // 子键，如 REQUEST_HEADERS:User-Agent
}

export interface ParseResult {
  rules: ParsedRule[][];
  errors: string[];
}

/** 请求上下文（从 HTTP 请求中提取的待检数据） */
export interface WafRequestContext {
  method: string;
  path: string;
  queryString: string;
  requestUri: string;
  args: Record<string, string[]>;
  headers: Record<string, string>;
  cookies: Record<string, string>;
  bodyText: string;
  remoteAddr: string;
}

export interface RuleMatch {
  ruleId: number;
  msg: string;
  severity: Severity;
  action: RuleAction;
  status: number;
  category: string;
  variable: string;
  matchedValue: string;
  operator: string;
}

export interface EvaluationResult {
  blocked: boolean;
  status: number;
  matches: RuleMatch[];
}

export interface ProtectedApp {
  id: string;
  name: string;
  slug: string;
  domain: string | null;
  upstream_url: string;
  description: string | null;
  enabled: boolean;
  mode: "protection" | "detection";
  rule_set_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface RuleSetRow {
  id: string;
  name: string;
  version: string;
  source: string;
  description: string | null;
  status: string;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface WafRuleRow {
  id: string;
  rule_set_id: string;
  rule_id: number;
  name: string;
  description: string | null;
  category: string;
  severity: Severity;
  action: RuleAction;
  enabled: boolean;
  variables: string;
  operator: string;
  pattern: string;
  sec_rule: string;
  created_at: string;
  updated_at: string;
}

export interface WafLogRow {
  id: string;
  app_id: string | null;
  request_id: string;
  client_ip: string | null;
  method: string | null;
  uri: string | null;
  user_agent: string | null;
  action: LogAction;
  matched_rule_id: number | null;
  matched_rule_name: string | null;
  category: string | null;
  severity: string | null;
  matched_data: string | null;
  status_code: number | null;
  latency_ms: number | null;
  created_at: string;
}
