import { z } from "zod";
import { PROMPT_TEMPLATES, auditPrompt, logPrompt } from "../lib/ai/chat-prompts";
import { adminTools } from "./admin";
import { appTools } from "./apps";
import { byId, category, date, empty, id, page, search, severity, tool } from "./definition";
import { ruleTools } from "./rules";

const verdict = z.enum(["false_positive", "missed", "confirmed"]);
const filters = z.strictObject({
  app_id: id.optional(), request_id: id.optional(), category: category.optional(), severity: severity.optional(),
  action: z.enum(["blocked", "detected", "passed"]).optional(), ip: z.union([z.ipv4(), z.ipv6()]).optional(),
  verdict: verdict.or(z.literal("unmarked")).optional(), q: search.describe("URI 包含的文本"),
  from: date.optional(), to: date.optional(),
});
const range = z.enum(["24h", "7d", "30d"]);
const session_id = id.optional().describe("续聊时传原 session_id，省略则新建会话");
const template = z.enum(["audit", "fp", "situation", "secrule"]);

export const tools = [
  tool("auth_status", "read", "GET", "/auth/session", empty, "核对当前用户 ID、角色及 MCP 写入策略"),
  tool("auth_logout", "write", "DELETE", "/auth/session", empty, "退出当前 MCP 连接。本进程登录的会话同时在身份服务退出"),
  tool("stats", "read", "GET", "/stats", empty, "仪表盘总览、24 小时趋势、分布、来源和最近事件"),
  tool("system_info", "read", "GET", "/system/info", empty, "查看控制台、网关和演示站点的部署拓扑"),
  ...appTools,
  ...ruleTools,
  tool("logs_list", "read", "GET", "/logs", filters.extend(page(100)), "按应用、请求 ID、动作、分类、级别、来源、研判和时间筛选访问日志"),
  tool("logs_get", "read", "GET", "/logs", byId, "按日志 id 查详情，包括脱敏后的请求、地理位置、命中和研判记录"),
  tool("logs_export", "adminRead", "GET", "/logs/export", filters, "按筛选条件导出脱敏的 CSV 文本，最多 5000 条，不写本地文件", {
    format: "csv",
  }),
  tool("logs_verdict", "write", "POST", "/logs/[id]/verdict", byId.extend({
    verdict: verdict.nullable().describe("false_positive 误报，missed 漏报，confirmed 确认事件，null 清除"),
    note: z.string().max(4096).optional(),
    expected_verdict_at: date.nullable().describe("最近读取的 verdict_at，未研判时传 null，防止覆盖并发修改"),
  }), "保存或清除日志研判，先从 logs_get 读取原记录版本", { destructive: true }),
  tool("logs_handoff", "write", "POST", "/chat", z.strictObject({
    log_id: id, verdict: verdict.nullish(), session_id,
  }), "按日志 ID 和研判类型移交 AI 助手，在原会话继续或创建会话", {
    format: "chat",
    body: ({ log_id, verdict, session_id }) => ({
      session_id, message: logPrompt({ id: log_id, verdict: verdict ?? null }),
    }),
  }),
  tool("chat_sessions_list", "read", "GET", "/chat/sessions", empty, "列出最近的助手会话，分析师仅限当前连接中新建的会话"),
  tool("chat_sessions_get", "read", "GET", "/chat/sessions/[id]", byId, "读取会话与消息记录，可用该 id 继续对话"),
  tool("chat_sessions_create", "write", "POST", "/chat/sessions", z.strictObject({
    title: z.string().trim().max(255).optional(),
  }), "新建空白助手会话"),
  tool("chat_sessions_delete", "adminWrite", "DELETE", "/chat/sessions/[id]", byId, "删除会话和关联消息"),
  tool("chat_send", "write", "POST", "/chat", z.strictObject({
    session_id, message: z.string().trim().min(1).max(65536).optional(), template: template.optional(),
  }).refine(args => Boolean(args.message || args.template)),
  "向助手发送消息或运行页面快捷模板，返回 session_id 和可能的待确认操作。待确认项不会自动执行", {
    format: "chat",
    body: args => ({
      ...args, message: args.message ?? PROMPT_TEMPLATES.find(item => item.key === args.template)?.prompt,
    }),
  }),
  tool("chat_confirm", "adminWrite", "POST", "/chat/confirm", z.strictObject({
    session_id: id, confirmation_id: id, approved: z.boolean().describe("true 执行原操作，false 拒绝"),
  }), "处理本连接收到的 AI 待确认操作。核对参数后明确批准或拒绝，不可跨会话使用", {
    format: "chat", destructive: true,
  }),
  tool("changes_list", "read", "GET", "/changes", z.strictObject({ limit: z.int().min(1).max(100).optional() }),
    "查看 AI 变更记录和回滚状态"),
  tool("changes_rollback", "adminWrite", "POST", "/changes/[id]/rollback", byId, "按变更快照回滚一次 AI 写操作", {
    destructive: true,
  }),
  tool("audit_list", "read", "GET", "/audit", empty, "列出历史审计报告及统计摘要"),
  tool("audit_get", "read", "GET", "/audit", byId, "按报告 ID 查看完整审计报告"),
  tool("audit_delete", "adminWrite", "DELETE", "/audit", byId, "删除历史审计报告"),
  tool("audit_chat", "write", "POST", "/chat", z.strictObject({ range, session_id }),
    "按审计页面工作流在对话中生成报告，管理员可另行确认归档", {
      format: "chat",
      body: ({ range, session_id }, { actor }) => ({
        session_id, template: "audit", message: auditPrompt(range, actor.role === "admin"),
      }),
    }),
  tool("audit_generate", "adminWrite", "POST", "/ai/audit", z.strictObject({ range }),
    "通过兼容接口生成并直接归档审计报告，消耗模型额度。需要归档前预览时用 audit_chat", { format: "audit" }),
  ...adminTools,
];

export const catalog = new Map(tools.map(definition => [definition.name, definition]));
