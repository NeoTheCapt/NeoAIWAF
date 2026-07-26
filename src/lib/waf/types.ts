// WAF 引擎核心类型定义（ModSecurity 兼容：SecRule + CRS 异常评分模型）

export type Severity = "critical" | "high" | "medium" | "low";
export type RuleAction = "block" | "log";
export type LogAction = "blocked" | "passed" | "detected";

/** setvar 动作（CRS 异常评分核心）：setvar:'tx.key=+value' */
export interface SetvarAction {
  key: string; // 如 tx.anomaly_score（统一小写存储）
  op: "set" | "inc" | "dec";
  value: string; // 原始值，可含 %{tx.xxx} 宏引用
}

/** 解析后的单条 SecRule / SecAction */
export interface ParsedRule {
  raw: string;
  ruleId: number;
  variables: RuleVariable[];
  operator: string; // 如 @rx / @pm / @contains / @detectSQLi
  operatorArg: string;
  negated: boolean;
  msg: string;
  logdata: string; // logdata 动作原文（展示用）
  severity: Severity;
  action: RuleAction;
  /** deny 为显式阻断（不受 SecDefaultAction 影响）；block 继承默认阻断动作 */
  explicitBlock: boolean;
  status: number;
  tags: string[];
  transformations: string[];
  chain: boolean;
  log: boolean;
  phase: number;
  setvars: SetvarAction[];
  capture: boolean;
  /** SecAction 单元：无条件执行（恒匹配），常用于 TX 初始化 */
  isSecAction: boolean;
  /** skipAfter 动作：命中后跳转到指定 SecMarker 之后 */
  skipAfter: string | null;
  /** SecMarker 锚点名（该行本身不产生检测） */
  marker: string | null;
}

export interface RuleVariable {
  collection: string; // ARGS / REQUEST_HEADERS / REQUEST_BODY / TX ...
  key?: string; // 子键，如 REQUEST_HEADERS:User-Agent
  /** & 前缀：取集合元素计数而非值 */
  count?: boolean;
}

export interface ParseResult {
  rules: ParsedRule[][];
  errors: string[];
  /** SecDefaultAction 定义的默认阻断动作（未定义时为 deny） */
  defaultAction?: "pass" | "deny";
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
  /** TX 事务集合（ModSecurity 请求级变量，键为小写 tx. 前缀，如 tx.anomaly_score） */
  tx: Record<string, string>;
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
  /** 请求结束时 TX 集合快照（含异常评分） */
  tx: Record<string, string>;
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
  /** 真实 IP 来源：remote | x-forwarded-for | x-real-ip | custom */
  real_ip_header: string;
  real_ip_custom_header: string | null;
  /** WebSocket 透传开关 */
  ws_enabled: boolean;
  /** Host 头改写：origin | upstream | custom */
  host_mode: string;
  custom_host: string | null;
  upstream_timeout_sec: number;
  max_body_kb: number;
  /** 应用级 HTTPS（SNI 证书） */
  tls_enabled: boolean;
  tls_cert: string | null;
  tls_key: string | null;
  /** 请求日志记录配置 */
  log_config: AppLogConfig;
  /** Basic Auth 访问控制 */
  basic_auth: AppBasicAuth;
  /** IP 访问控制（allow/deny CIDR 列表） */
  ip_acl: AppIpAcl;
  /** 请求/响应头改写 */
  header_ops: AppHeaderOps;
  /** 维护模式 */
  maintenance: AppMaintenance;
  created_at: string;
  updated_at: string;
}

/** 应用请求日志记录配置 */
export interface AppLogConfig {
  /** headers 记录模式：all 全量 | none 不记录 | list 仅 header_list 指定 */
  headers?: "all" | "none" | "list";
  header_list?: string[];
  /** 是否记录请求体（截断 4KB） */
  log_body?: boolean;
  /** 值遮罩的敏感头（小写） */
  mask_headers?: string[];
}

/** 应用 Basic Auth 配置（密码仅存 bcrypt 哈希） */
export interface AppBasicAuth {
  enabled?: boolean;
  realm?: string;
  users?: { username: string; password_hash: string }[];
}

/** 应用 IP 访问控制：deny 优先；allow 非空时为白名单语义 */
export interface AppIpAcl {
  allow?: string[];
  deny?: string[];
}

/** 应用请求/响应头改写配置 */
export interface AppHeaderOps {
  request_set?: Record<string, string>;
  request_remove?: string[];
  response_set?: Record<string, string>;
  response_remove?: string[];
}

/** 应用维护模式配置 */
export interface AppMaintenance {
  enabled?: boolean;
  message?: string;
}

/** 应用路径路由规则（app_routes 表行） */
export interface AppRouteRow {
  id: string;
  app_id: string;
  path_prefix: string;
  upstream_url: string;
  rewrite_prefix: string | null;
  priority: number;
  enabled: boolean;
  created_at: string;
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
