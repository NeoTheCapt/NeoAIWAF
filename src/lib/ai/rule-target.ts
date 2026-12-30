interface RuleSetInfo {
  id: string;
  name: string;
  status: string;
}

export function planRuleTarget(existing: RuleSetInfo | null, explicit: boolean) {
  if (!existing) {
    if (explicit) throw new Error("目标规则集不存在");
    return { id: null, name: "AI Generated Rules", action: "create" } as const;
  }
  if (existing.status === "archived") throw new Error("不能向已归档的规则集添加规则");
  return {
    id: existing.id,
    name: existing.name,
    action: !explicit && existing.status === "draft" ? "activate" : "use",
  } as const;
}

export type RuleTarget = ReturnType<typeof planRuleTarget>;

export async function confirmRuleTarget(
  approved: RuleTarget,
  current: RuleTarget,
  store: { create: () => Promise<string>; activate: (id: string) => Promise<void> },
) {
  if (approved.id !== current.id || approved.action !== current.action || approved.name !== current.name) {
    throw new Error("目标规则集已发生变化，请重新确认");
  }
  if (current.action === "create") return store.create();
  if (current.action === "activate") await store.activate(current.id);
  return current.id;
}
