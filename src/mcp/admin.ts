import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { z } from "zod";
import type { SettingKey } from "../lib/waf/settings-form";
import { trustedBase } from "./config";
import { byId, category, date, empty, hasChanges, id, label, page, ref, search, tool, type ToolContext } from "./definition";
import { McpError } from "./security";

const settings = z.strictObject({
  engine_mode: z.enum(["on", "detection", "off"]).describe("on 按应用模式，detection 仅告警，off 关闭引擎"),
  paranoia_level: z.int().min(1).max(4),
  anomaly_threshold: z.int().min(1).max(100),
  ai_audit_enabled: z.boolean(),
  log_retention_days: z.int().min(1).max(365),
  chat_retention_days: z.int().min(0).max(365).describe("0 表示永久保留"),
  ai_max_tool_rounds: z.int().min(1).max(20),
  ai_max_tokens: z.int().min(256).max(128000),
  ai_temperature: z.number().min(0).max(2),
  ai_context_messages: z.int().min(5).max(200),
  ai_system_prompt: z.string().max(32768),
  block_page_html: z.string().max(131072),
  maintenance_page_html: z.string().max(131072),
} satisfies Record<SettingKey, z.ZodType>).partial().refine(hasChanges);

const role = z.enum(["analyst", "admin"]);
const model = z.strictObject({
  name: label,
  provider: z.enum(["openai-compatible", "anthropic"]),
  endpoint_ref: ref.describe("预配置的 LLM_URL 和同名 LLM_KEY 别名。省略对应密钥时清空原密钥"),
  model: z.string().trim().min(1).max(255),
  temperature: z.number().min(0).max(2).nullish(),
  max_tokens: z.int().positive().nullish(),
  reasoning_effort: z.enum(["none", "minimal", "low", "medium", "high", "xhigh"]).nullish(),
  extra_params: z.record(z.string().min(1).max(128), z.unknown()).nullish(),
  is_default: z.boolean().optional(), enabled: z.boolean().optional(),
});

function modelBody(input: Partial<z.infer<typeof model>> & { id?: string }, { config, redactor }: ToolContext) {
  const { endpoint_ref, ...fields } = input;
  delete fields.id;
  if (!endpoint_ref) return fields;
  // 地址与凭据必须成对切换，防止将已保存的密钥转发到模型临时指定的目标。
  const base_url = trustedBase(config.reference("LLM_URL", endpoint_ref), "模型地址");
  const api_key = config.reference("LLM_KEY", endpoint_ref, true);
  return { ...fields, base_url, api_key: api_key ? redactor.protect(api_key) : "" };
}

async function geoUpload(alias: string, { config, signal }: ToolContext) {
  const filename = config.reference("GEOIP_FILE", alias)!;
  if (!isAbsolute(filename) || !filename.endsWith(".mmdb")) throw new McpError("请预先配置 .mmdb 文件的绝对路径");
  const file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    .catch(() => { throw new McpError("无法打开预配置的 GeoIP 数据库文件"); });
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size < 16 || stat.size > 100 * 1024 * 1024) {
      throw new McpError("GeoIP 数据库必须是大小不超过 100 MiB 的普通文件");
    }
    // 固定读取上限并检查 MMDB 元数据标记，不接受模型提供的路径、下载链接或文件内容。
    const bytes = new Uint8Array(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      signal.throwIfAborted();
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) throw new McpError("GeoIP 文件不完整");
      offset += bytesRead;
    }
    const tail = Buffer.from(bytes.subarray(-131072));
    if (!tail.includes(Buffer.from("\xab\xcd\xefMaxMind.com", "latin1"))) throw new McpError("GeoIP 数据库格式无效");
    const data = new FormData();
    data.set("file", new Blob([bytes]), "GeoLite2-City.mmdb");
    return data;
  } finally {
    await file.close();
  }
}

export const adminTools = [
  tool("settings_get", "read", "GET", "/settings", z.strictObject({ scope: z.literal("features").optional() }),
    "读取全局配置，scope=features 仅查询 AI 功能开关"),
  tool("settings_update", "adminWrite", "PUT", "/settings", z.strictObject({ changes: settings }),
    "仅更新 changes 指定项，包括引擎模式、阈值、保留期限、AI 参数、拦截页和维护页"),
  tool("geoip_status", "adminRead", "GET", "/settings/geoip", empty, "查看 GeoIP 数据库加载状态和下载配置状态"),
  tool("geoip_reload", "adminWrite", "POST", "/settings/geoip", empty,
    "重新加载控制台的 GeoIP 数据库", { body: () => ({ action: "reload" }) }),
  tool("geoip_download", "adminWrite", "POST", "/settings/geoip", z.strictObject({
    account_id: z.string().regex(/^\d{1,32}$/).optional(), license_key_ref: ref.optional(),
  }).refine(input => Boolean(input.account_id) === Boolean(input.license_key_ref)),
  "下载并安装 GeoLite2 City。同时省略账户 ID 和许可证别名时使用控制台配置", {
    destructive: true,
    body: ({ account_id, license_key_ref }, { config, redactor }) => ({
      action: "download", account_id,
      license_key: license_key_ref ? redactor.protect(config.reference("GEOIP_LICENSE", license_key_ref)!) : undefined,
    }),
  }),
  tool("geoip_upload", "adminWrite", "POST", "/settings/geoip", z.strictObject({ file_ref: ref }),
    "上传并安装预先授权的本地 .mmdb，按 GEOIP_FILE 别名选择", {
      destructive: true, body: ({ file_ref }, context) => geoUpload(file_ref, context),
    }),
  tool("llm_list", "adminRead", "GET", "/llm-configs", empty, "列出模型配置、启用和默认状态，不返回密钥"),
  tool("llm_create", "adminWrite", "POST", "/llm-configs", model, "新建模型配置，模型端点由预配置别名指定", {
    body: modelBody,
  }),
  tool("llm_update", "adminWrite", "PATCH", "/llm-configs/[id]", model.partial().extend({ id }).refine(hasChanges),
    "更新模型配置。省略 endpoint_ref 保留地址和密钥，传入时整体替换", { body: modelBody }),
  tool("llm_default", "adminWrite", "POST", "/llm-configs/[id]", byId, "启用并切换默认模型", {
    query: { action: "default" }, destructive: true,
  }),
  tool("llm_test", "adminWrite", "POST", "/llm-configs/[id]", byId, "调用已保存的模型测试连接，可能消耗模型额度", {
    query: { action: "test" },
  }),
  tool("llm_delete", "adminWrite", "DELETE", "/llm-configs/[id]", byId, "删除模型配置"),
  tool("users_list", "adminRead", "GET", "/admin/users", z.strictObject({
    ...page(100), page: z.int().min(1).max(1_000_000).default(1), q: search,
  }), "按邮箱或姓名分页查询账号、角色和状态"),
  tool("users_create", "adminWrite", "POST", "/admin/users", z.strictObject({
    email: z.email().max(255), full_name: label.optional(), role, password_ref: ref,
  }), "创建用户，使用管理员提供的 USER_PASSWORD 别名。不会向模型回传密码", {
    body: ({ password_ref, ...user }, { config, redactor }) => {
      const password = config.reference("USER_PASSWORD", password_ref)!;
      if (password.length < 6) throw new McpError("新用户密码配置长度不足");
      return { ...user, password: redactor.protect(password) };
    },
  }),
  tool("users_update", "adminWrite", "PATCH", "/admin/users/[id]", byId.extend({
    role: role.optional(), status: z.enum(["active", "disabled"]).optional(),
  }).refine(hasChanges), "修改其他用户的角色、启用或禁用账号，id 使用 user_id"),
  tool("security_logs", "adminRead", "GET", "/admin/security-logs", z.strictObject({
    ...page(100), q: search,
    event: z.enum(["login_success", "login_failed", "logout", "register", "user_create", "user_role_change", "user_status_change"]).optional(),
  }), "按事件类型、邮箱、详情或 IP 查询账号安全日志"),
  tool("system_logs", "adminRead", "GET", "/admin/system-logs", z.strictObject({
    ...page(200), q: search, level: z.enum(["debug", "info", "warn", "error"]).optional(),
    category: category.optional(), start_date: date.optional(), end_date: date.optional(),
  }), "按时间、级别、分类和消息关键词查询系统及模型调用日志"),
];
