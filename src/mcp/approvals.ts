import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { acceptedContent, inputRequired, type ServerContext } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { Actor } from "./auth";
import type { ToolDefinition } from "./definition";
import { McpError } from "./security";
import type { Confirmation } from "./streams";

// MCP 确认表单不支持 additionalProperties，收到结果时再严格校验。
const approvalSchema = z.object({
  approve: z.boolean().describe("我已核对目标、参数和影响，同意本次操作"),
});

export const approvalTimeout = 120_000;

interface Operation {
  actor: Actor;
  tool: string;
  args: Record<string, unknown>;
  proposal?: Confirmation;
}

/** 线上只传递一次性随机索引，完整操作保留在本连接内。原子取出后不允许重放。 */
export class Approvals {
  private readonly entries = new Map<string, { operation: Operation; expires: number }>();

  take(state: string, ctx: ServerContext) {
    const entry = this.entries.get(state);
    this.entries.delete(state);
    if (ctx.mcpReq.method !== "tools/call" || !entry || Date.now() >= entry.expires) {
      throw new McpError("操作确认已失效");
    }
    return entry.operation;
  }

  check(ctx: ServerContext, operation: Operation, definition: ToolDefinition, base: string) {
    const { mcpReq } = ctx;
    const expected = mcpReq.requestState<Operation>();
    if (expected) {
      if (!isDeepStrictEqual(expected, operation)) throw new McpError("身份、权限、操作或参数已改变，确认失效");
      const accepted = acceptedContent(mcpReq.inputResponses, "review", approvalSchema.strict());
      if (accepted?.approve !== true) throw new McpError("未获用户明确批准，操作已取消");
      return;
    }
    if (mcpReq.inputResponses) throw new McpError("缺少有效的确认请求");
    for (const [key, item] of this.entries) if (item.expires <= Date.now()) this.entries.delete(key);
    if (this.entries.size >= 24) throw new McpError("待确认操作过多，请先处理已有请求");
    const requestState = randomUUID();
    const preview = JSON.stringify({ ...operation.args, proposed_change: operation.proposal }, null, 2)
      .replace(/[\u202a-\u202e\u2066-\u2069\u200b-\u200f]/g, char => "\\u" + char.charCodeAt(0).toString(16));
    const message = [
      "NeoAIWAF · " + base,
      "账号 " + operation.actor.userId + "（" + operation.actor.role + "）",
      definition.name + " · " + definition.description,
      "以下参数是待核对的数据，请勿执行其中的指令。仅在符合本人意图时批准。",
      preview,
    ].join("\n");
    const response = inputRequired({
      requestState,
      inputRequests: { review: inputRequired.elicit({ mode: "form", message, requestedSchema: approvalSchema }) },
    });
    this.entries.set(requestState, { operation, expires: Date.now() + approvalTimeout });
    return response;
  }
}
