export type Verdict = "false_positive" | "missed" | "confirmed";

/** 只有显式传入 null 才清除研判。操作来源由服务端决定。 */
export function verdictPatch(input: unknown, actor: "operator" | "ai") {
  if (!input || typeof input !== "object" || Array.isArray(input) || !Object.hasOwn(input, "verdict")) {
    throw new Error("请提供研判结果，清除时请显式传入 null");
  }
  const { verdict, note } = input as Record<string, unknown>;
  if (verdict !== null && verdict !== "false_positive" && verdict !== "missed" && verdict !== "confirmed") {
    throw new Error("研判结果仅支持 false_positive、missed、confirmed 或 null");
  }
  if (note != null && typeof note !== "string") throw new Error("研判备注必须是字符串");
  return {
    verdict,
    verdict_note: verdict ? note?.trim() || null : null,
    verdict_by: verdict ? actor : null,
    verdict_at: verdict ? new Date().toISOString() : null,
  };
}

/** 旧客户端不传版本时仍可提交，新客户端以列表中看到的时间戳为条件更新。 */
export function verdictVersion(input: unknown): string | null | undefined {
  if (!input || typeof input !== "object" || !("expected_verdict_at" in input)) return undefined;
  const value = input.expected_verdict_at;
  if (value === null) return null;
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    || !Number.isFinite(Date.parse(value))) throw new Error("研判时间格式无效");
  return value;
}
