import { isChatHistory } from "../lib/ai/chat-message";
import { routeVersionPattern } from "../lib/waf/route-input";
import type { Actor, Verified } from "./auth";
import { ConsoleAuth } from "./auth";
import { catalog } from "./catalog";
import type { Config } from "./config";
import type { ToolDefinition } from "./definition";
import { ConsoleHttp, type Fetcher } from "./http";
import { previewRoute } from "./preview";
import { isRecord, McpError, Redactor, validateInput } from "./security";
import { readAudit, readChat, redactCsv, type Confirmation } from "./streams";

interface Proposal {
  userId: string;
  sessionId: string;
  expires: number;
  details: Confirmation;
  reviewable: boolean;
}

// chat_confirm 也会产生真实写入。开启工具白名单时，不能以 AI 为跳板跨过直接操作的授权范围。
const aiWrites = new Map([
  ["create_rule", "rules_create"], ["update_rule", "rules_update"], ["delete_rule", "rules_delete"],
  ["create_app", "apps_create"], ["update_app", "apps_update"], ["delete_app", "apps_delete"],
  ["update_setting", "settings_update"], ["mark_log", "logs_verdict"],
  ["save_audit_report", "audit_generate"], ["rollback_change", "changes_rollback"],
]);

/** 每个实例仅用于一个 MCP 客户端，绝不跨连接缓存身份或 AI 待确认项。 */
export class Operations {
  readonly redactor = new Redactor();
  readonly auth: ConsoleAuth;
  private readonly http: ConsoleHttp;
  private readonly proposals = new Map<string, Proposal>();
  private readonly routeVersions = new Map<string, string>();
  private writing = false;
  // 现有 chat_sessions 没有所有者列。分析师不能凭一个外部 ID 读取或续聊其他账号的记录。
  private readonly analystSessions = new Set<string>();

  constructor(readonly config: Config, fetcher: Fetcher) {
    for (const name of config.tools ?? []) {
      if (!catalog.has(name)) throw new McpError("NEOAIWAF_MCP_TOOLS 含未知工具名或空项");
    }
    this.http = new ConsoleHttp(config.base, fetcher, this.redactor);
    this.auth = new ConsoleAuth(config, this.http);
  }

  allowed(definition: ToolDefinition, role: string) {
    return (!definition.admin || role === "admin") && (!definition.write || this.config.write)
      && (!this.config.tools || this.config.tools.has(definition.name));
  }

  /** 将读取时的路由版本纳入本次审批，避免确认期间的另一次读取悄悄改掉写入条件。 */
  withRouteVersion(name: string, args: Record<string, unknown>) {
    if (name === "routes_replace" && typeof args.id === "string" && args.expected_version === undefined) {
      const version = this.routeVersions.get(args.id);
      if (version) return { ...args, expected_version: version };
    }
    return args;
  }

  checkScope(definition: ToolDefinition, args: Record<string, unknown>, actor: Actor) {
    if (actor.role === "admin") {
      if (definition.name === "users_update" && args.id === actor.userId) throw new McpError("不能修改自己的角色或状态", 403);
      return;
    }
    const sessionId = definition.name === "chat_sessions_get" ? args.id : args.session_id;
    if (typeof sessionId === "string" && !this.analystSessions.has(sessionId)) {
      throw new McpError("分析师只能访问当前连接中新建的会话", 403);
    }
  }

  private rememberSession(id: string) {
    if (this.analystSessions.size >= 100) this.analystSessions.delete(this.analystSessions.values().next().value!);
    this.analystSessions.add(id);
  }

  proposal(args: Record<string, unknown>, userId: string): Confirmation {
    const proposal = this.proposals.get(String(args.confirmation_id));
    if (!proposal || proposal.userId !== userId || proposal.sessionId !== args.session_id || proposal.expires <= Date.now()) {
      throw new McpError("找不到当前账号、连接和会话对应的待确认项，可能已经执行或过期");
    }
    if (args.approved && !proposal.reviewable) throw new McpError("该操作无法完整展示，只能拒绝，请重新发起", 403);
    const action = aiWrites.get(proposal.details.tool);
    if (args.approved && (!action || (this.config.tools && !this.config.tools.has(action)))) {
      throw new McpError("此 AI 写操作不在当前授权范围内", 403);
    }
    return proposal.details;
  }

  async execute(definition: ToolDefinition, args: Record<string, unknown>, verified: Verified,
    requestSignal: AbortSignal, progress: (message: string) => void) {
    const { actor, session } = verified;
    const { name, write } = definition;
    // 退出请求本身仍需完成审计，同时停止同一连接上所有尚未完成的业务请求。
    const signal = name === "auth_logout" ? requestSignal : AbortSignal.any([requestSignal, this.auth.signal]);
    if (write && this.writing) throw new McpError("另一项写操作正在执行，请待其结束后核对状态");
    if (write) this.writing = true;
    try {
      signal.throwIfAborted();
      if (name === "routes_preview") {
        return this.redactor.clean(await previewRoute(this.http, session, signal, args));
      }
      if (name === "auth_logout") {
        this.proposals.clear();
        this.analystSessions.clear();
        this.routeVersions.clear();
        return await this.auth.logout(session, signal);
      }
      if (name === "chat_confirm") {
        const proposal = this.proposal(args, actor.userId);
        this.proposals.delete(proposal.confirmation_id);
      }
      const request = await definition.request(args, { config: this.config, actor, redactor: this.redactor, signal });
      signal.throwIfAborted();
      if (request.format === "chat") {
        const stream = await this.http.request(request, session, signal);
        const initial = typeof args.session_id === "string" ? args.session_id : undefined;
        const result = await readChat(stream, signal, progress, initial, sessionId => {
          if (actor.role === "analyst" && !initial) this.rememberSession(sessionId);
        });
        if (result.confirmation) {
          const details = result.confirmation;
          // 不能让用户批准带有隐藏参数的操作，也不能在内存中长期保留超大的模型输出。
          let reviewable = false;
          try {
            validateInput(details, this.redactor);
            reviewable = typeof details.summary === "string" && aiWrites.has(details.tool);
          } catch (error) {
            if (!(error instanceof McpError)) throw error;
          }
          if (!reviewable) {
            result.confirmation = {
              type: "confirmation_required", confirmation_id: details.confirmation_id, tool: "unavailable",
              args: {}, summary: "操作含敏感信息、超出限制或无法识别，无法完整展示，只能拒绝。",
            };
          }
          const now = Date.now();
          for (const [key, proposal] of this.proposals) if (proposal.expires <= now) this.proposals.delete(key);
          if (this.proposals.size >= 32) throw new McpError("待确认的 AI 操作过多，请先处理已有请求");
          this.proposals.set(details.confirmation_id, {
            sessionId: result.session_id, userId: actor.userId, details: result.confirmation,
            reviewable, expires: now + 10 * 60_000,
          });
        }
        return this.redactor.clean(result);
      }
      if (request.format === "audit") {
        const stream = await this.http.request(request, session, signal);
        return this.redactor.clean(await readAudit(stream, signal, progress));
      }
      if (request.format === "csv") {
        const response = await this.http.request(request, session, signal);
        const requestId = typeof args.request_id === "string" ? args.request_id : undefined;
        return { csv: redactCsv(await response.text(), this.redactor, requestId) };
      }
      const result = await this.http.json(request, session, signal).catch(error => {
        if (name === "routes_replace" && error instanceof McpError && error.status === 503) {
          throw new McpError("无法确认路径路由保存结果，请先调用 routes_list 核对当前配置，再决定是否重试", 503);
        }
        throw error;
      });
      if ((name === "routes_list" || name === "routes_replace") && typeof args.id === "string" && isRecord(result)
        && typeof result.version === "string" && routeVersionPattern.test(result.version)) {
        this.routeVersions.delete(args.id);
        this.routeVersions.set(args.id, result.version);
        if (this.routeVersions.size > 100) this.routeVersions.delete(this.routeVersions.keys().next().value!);
      }
      if (name === "chat_sessions_get" && (typeof args.id !== "string"
          || !isChatHistory(result, args.id) || result.id !== args.id)) {
        throw new McpError("历史消息格式异常或会话不匹配，请核对会话 ID 和控制台版本");
      }
      if (actor.role === "analyst" && name === "chat_sessions_create" && isRecord(result) && typeof result.id === "string") {
        this.rememberSession(result.id);
      }
      if (actor.role === "analyst" && name === "chat_sessions_list") {
        if (!isRecord(result) || !Array.isArray(result.items)) throw new McpError("会话列表格式无效");
        const items = result.items.filter(row => isRecord(row) && typeof row.id === "string" && this.analystSessions.has(row.id));
        return { items: this.redactor.clean(items), scope: "connection" };
      }
      if (name === "logs_list" && args.request_id !== undefined) {
        if (!isRecord(result) || !Array.isArray(result.items)
          || !result.items.every(row => isRecord(row) && row.request_id === args.request_id)) {
          throw new McpError("日志列表与 request_id 筛选不一致，请核对控制台版本");
        }
      }
      if (name === "logs_get") {
        const item = isRecord(result) && Array.isArray(result.items) && result.items.find(row => isRecord(row) && row.id === args.id);
        if (!item) throw new McpError("找不到对应的日志记录，请核对日志 ID 与控制台版本", 404);
        return this.redactor.clean(item);
      }
      if (name === "chat_sessions_delete") {
        for (const [key, proposal] of this.proposals) if (proposal.sessionId === args.id) this.proposals.delete(key);
      }
      return this.redactor.clean(result);
    } finally {
      if (write) this.writing = false;
    }
  }
}
