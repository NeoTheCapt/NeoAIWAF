import { z } from "zod";
import { aliasPattern, type Config } from "./config";
import type { Actor } from "./auth";
import type { ApiRequest, Format, Method } from "./http";
import { McpError, type Redactor } from "./security";

export const id = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/).describe("列表中的记录 ID，非规则编号或名称");
export const byId = z.strictObject({ id });
export const empty = z.strictObject({});
export const ref = z.string().regex(aliasPattern).describe("管理员预先配置的环境变量别名，不传值或变量全名");
export const label = z.string().trim().min(1).max(128);
export const description = z.string().max(4096);
export const severity = z.enum(["critical", "high", "medium", "low"]);
export const category = z.string().trim().min(1).max(48);
export const search = z.string().trim().min(1).max(512).optional();
export const page = (limit: number) => ({
  page: z.int().min(1).max(1_000_000).optional(),
  page_size: z.int().min(1).max(limit).optional(),
});
export const date = z.iso.datetime({ offset: true });
export const hasChanges = (input: Record<string, unknown>) => Object.keys(input).some(key => key !== "id");

type Access = "read" | "adminRead" | "write" | "adminWrite";
type Args = Record<string, unknown>;

export interface ToolContext {
  config: Config;
  actor: Actor;
  redactor: Redactor;
  signal: AbortSignal;
}

export interface ToolDefinition {
  name: string;
  description: string;
  method: Method;
  route: string;
  admin: boolean;
  write: boolean;
  destructive: boolean;
  schema: z.ZodType<Args>;
  request: (args: Args, context: ToolContext) => Promise<ApiRequest>;
}

export function tool<S extends z.ZodType<Args>>(
  name: string, access: Access, method: Method, route: string,
  schema: S, description: string, options: {
    format?: Format;
    destructive?: boolean;
    query?: Record<string, string>;
    body?: (args: z.output<S>, context: ToolContext) => object | Promise<object>;
  } = {},
): ToolDefinition {
  return {
    name, method, route, schema, description,
    admin: access === "adminRead" || access === "adminWrite",
    write: access === "adminWrite" || access === "write",
    destructive: options.destructive ?? ["PUT", "PATCH", "DELETE"].includes(method),
    async request(args, context) {
      const params = { ...args };
      let path = route;
      if (route.includes("[id]")) {
        if (!id.safeParse(params.id).success) throw new McpError("请提供有效的记录 ID");
        path = route.replace("[id]", String(params.id));
        delete params.id;
      }
      const request: ApiRequest = { path, method, format: options.format };
      if (method === "GET" || method === "DELETE") {
        request.query = { ...params, ...options.query };
      } else {
        request.query = options.query;
        request.body = options.body ? await options.body(args as z.output<S>, context) : params;
      }
      return request;
    },
  };
}

export function parseArgs(tool: ToolDefinition, input: unknown): Args {
  const parsed = tool.schema.safeParse(input);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const field = first.path.map(part => typeof part === "number" ? "[" + (part + 1) + "]" : String(part))
      .join(".").replaceAll(".[", "[");
    const hint = first.code === "custom" && typeof first.params?.hint === "string" ? first.params.hint
      : first.code === "invalid_value" ? "请使用 " + first.values.join("、")
      : first.code === "unrecognized_keys" ? "含未声明字段"
      : first.code === "custom" ? "请核对必填字段、组合限制及是否有需要更新的配置"
      : "格式或取值不正确，请按工具参数说明填写";
    throw new McpError((field ? "参数 " + field : tool.name + " 参数") + " " + hint);
  }
  return parsed.data;
}
