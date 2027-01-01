import { z } from "zod";
import { byId, category, description, empty, hasChanges, id, label, page, search, severity, tool } from "./definition";

const version = z.string().trim().min(1).max(64);
const ruleSet = z.strictObject({
  name: label, version: version.optional(), description: description.nullish(),
  status: z.enum(["active", "draft"]).optional(),
});
const secRule = z.string().trim().min(1).max(64 * 1024).describe("NeoAIWAF 支持的 ModSecurity SecRule 文本");
const action = z.enum(["block", "log"]);
const fields = z.record(z.string().min(1).max(128), z.string().max(8192));

export const ruleTools = [
  tool("rulesets_list", "read", "GET", "/rulesets", empty, "列出规则集、版本、启用规则数和绑定应用数"),
  tool("rulesets_get", "read", "GET", "/rulesets/[id]", byId, "读取规则集详情和规则统计"),
  tool("rulesets_create", "adminWrite", "POST", "/rulesets", ruleSet, "新建自定义规则集，默认草稿"),
  tool("rulesets_update", "adminWrite", "PATCH", "/rulesets/[id]", ruleSet.partial().extend({
    id, status: z.enum(["draft", "active", "archived"]).optional(), is_default: z.boolean().optional(),
  }).refine(hasChanges), "修改、激活、归档规则集或切换默认规则集"),
  tool("rulesets_delete", "adminWrite", "DELETE", "/rulesets/[id]", byId, "删除规则集，同时解除对应应用绑定"),
  tool("rulesets_clone", "adminWrite", "POST", "/rulesets/[id]/clone",
    byId.extend({ version: version.optional() }), "将规则集及全部规则克隆到新草稿版本"),
  tool("crs_latest", "read", "GET", "/rulesets/[id]/sync-upstream", byId, "通过控制台查询 OWASP CRS 最新正式版，不执行同步"),
  tool("crs_sync", "adminWrite", "POST", "/rulesets/[id]/sync-upstream", byId.extend({
    version: z.string().max(32).regex(/^v?\d+\.\d+\.\d+$/i).optional(), force: z.boolean().optional(),
  }), "同步官方 CRS 规则和词表。上游已移除的规则会被删除，省略版本使用最新版", { destructive: true }),
  tool("rules_list", "read", "GET", "/rules", z.strictObject({
    ...page(200), set_id: id.optional(), category: category.optional(), severity: severity.optional(),
    enabled: z.boolean().optional(), q: search,
  }), "按规则集、分类、级别、启用状态和名称筛选规则"),
  tool("rules_get", "read", "GET", "/rules/[id]", byId, "读取规则、原始 SecRule 和解析结果，参数用记录 ID"),
  tool("rules_create", "adminWrite", "POST", "/rules", z.strictObject({
    rule_set_id: id, sec_rule: secRule, enabled: z.boolean().optional(), action_override: action.optional(),
  }), "将一条规则或完整规则链写入指定规则集，建议先运行 rules_test"),
  tool("rules_update", "adminWrite", "PATCH", "/rules/[id]", byId.extend({
    name: z.string().trim().min(1).max(255).optional(), category: category.optional(), description: description.nullish(),
    severity: severity.optional(), sec_rule: secRule.optional(), enabled: z.boolean().optional(), action: action.optional(),
  }).refine(hasChanges), "编辑规则、重新解析 SecRule、启停或调整执行动作"),
  tool("rules_delete", "adminWrite", "DELETE", "/rules/[id]", byId, "删除指定规则"),
  tool("rules_test", "read", "POST", "/rules/test", z.strictObject({
    sec_rule: secRule,
    input: z.strictObject({
      method: z.string().regex(/^[a-zA-Z]{1,20}$/).optional(),
      uri: z.string().max(8192).startsWith("/").optional(),
      args: fields.optional(), headers: fields.optional(), cookies: fields.optional(),
      body: z.string().max(64 * 1024).optional(), remote_addr: z.union([z.ipv4(), z.ipv6()]).optional(),
    }).optional(),
  }), "在规则沙箱评估模拟请求，返回匹配、评分变量和阻断结果。不会向目标站点发请求，只使用虚构的测试数据"),
  tool("rules_generate", "write", "POST", "/ai/generate-rule", z.strictObject({
    description: z.string().trim().min(1).max(8192), threat_intel: z.string().max(16384).optional(),
    count: z.int().min(1).max(5).optional(),
  }), "调用已配置的模型生成候选防护规则并校验，不自动入库，会消耗模型额度"),
];
