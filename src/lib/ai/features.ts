/** 关闭审计和规则生成时保留日常查询、人工维护和变更回滚。 */
export function requiresAiGeneration(tool: string, args: Record<string, unknown> = {}) {
  return tool === "create_rule" || tool === "save_audit_report"
    || (tool === "update_rule" && args.sec_rule !== undefined);
}

export const generationDisabled = "平台已关闭 AI 审计与规则生成";
