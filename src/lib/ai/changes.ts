import { normalizeAppFields } from "@/lib/waf/app-config";
import { parseSettingsUpdate } from "@/lib/waf/settings-form";

export function appPatch(args: Record<string, unknown>) {
  const fields: Record<string, unknown> = {};
  for (const key of ["name", "domain", "upstream_url", "description", "mode", "enabled"]) {
    if (args[key] !== undefined) fields[key] = args[key];
  }
  if (args.ruleset_id !== undefined) fields.rule_set_id = args.ruleset_id;
  const error = normalizeAppFields(fields);
  if (error) throw new Error(error);
  if (!Object.keys(fields).length) throw new Error("没有可更新的应用字段");
  return fields;
}

export function aiSetting(args: Record<string, unknown>) {
  const key = typeof args.key === "string" ? args.key.trim() : "";
  if (key !== "engine_mode" && key !== "chat_retention_days") {
    throw new Error("助手只可调整 engine_mode 或 chat_retention_days");
  }
  return parseSettingsUpdate({ key, value: args.value }).rows[0];
}

type Row = Record<string, unknown>;

const undoFields = {
  update_app: ["name", "domain", "upstream_url", "mode", "enabled", "rule_set_id", "description"],
  update_rule: ["name", "description", "category", "severity", "action", "enabled", "variables", "operator", "pattern", "sec_rule", "rule_id"],
};

/** 只恢复这一次写入的字段，更新时还需以数据库返回的版本为条件。 */
export function reversePatch(tool: keyof typeof undoFields, before: Row | null, after: Row | null) {
  if (!before || !after || !before.id || before.id !== after.id || typeof after.updated_at !== "string") {
    throw new Error("变更快照缺少目标或版本，无法安全回滚");
  }
  const patch: Row = {};
  for (const key of undoFields[tool]) {
    if (Object.hasOwn(after, key) && Object.hasOwn(before, key)) patch[key] = before[key];
  }
  if (!Object.keys(patch).length) throw new Error("快照中没有可恢复的字段");
  return { id: String(before.id), version: after.updated_at, patch };
}

/** 条件写入未命中表示目标已变动，不能把空结果记成操作成功。 */
export function requireChangedRow<T extends { data: unknown; error: unknown }>(result: T, label: string): NonNullable<T["data"]> {
  if (result.error) throw new Error(`${label}失败，请核对数据后再操作`);
  const row: T["data"] = result.data;
  if (row == null) throw new Error(`${label}未执行，目标已修改或删除，请刷新后重新确认`);
  return row;
}

/** 即使操作成功后审计落库失败，也要按实际执行结果刷新网关。 */
export async function finishChange(record: () => Promise<string>, reload?: () => Promise<void>) {
  try {
    return await record();
  } catch {
    throw new Error("操作已执行，但未能确认变更记录已保存，请核对结果，勿重复操作");
  } finally {
    await reload?.();
  }
}

interface RestoreStore {
  insertApp: (app: Row) => Promise<void>;
  insertRoutes: (routes: Row[]) => Promise<void>;
  enable: () => Promise<void>;
  removeDisabled: () => Promise<void>;
}

/** 路由就绪前不接收流量。旧快照未记录路由时只恢复已有应用字段。 */
export async function restoreApp(snapshot: Row, store: RestoreStore) {
  const { app_routes: routes = [], ...app } = snapshot;
  if (!app.id || !Array.isArray(routes) || routes.some(r => !r || r.app_id !== app.id)) {
    throw new Error("应用路由快照与原应用不一致");
  }
  if (!routes.length) return store.insertApp(app);

  await store.insertApp({ ...app, enabled: false });
  try {
    await store.insertRoutes(routes);
    if (app.enabled === true) await store.enable();
  } catch (error) {
    try {
      await store.removeDisabled();
    } catch {
      throw new Error("路由恢复失败，无法清理临时应用，请核对应用状态");
    }
    throw error;
  }
}

type ChangeStatus = "applied" | "rolling_back" | "rolled_back";
export async function rollbackOnce<T>(
  transition: (from: ChangeStatus, to: ChangeStatus) => Promise<boolean>,
  execute: () => Promise<T>,
) {
  if (!await transition("applied", "rolling_back")) throw new Error("变更已处理或正在回滚");
  let result: T;
  try {
    result = await execute();
  } catch (error) {
    const released = await transition("rolling_back", "applied").catch(() => false);
    if (!released) throw new Error("回滚失败且无法恢复变更状态，请核对原记录");
    throw error;
  }
  const completed = await transition("rolling_back", "rolled_back").catch(() => false);
  if (!completed) throw new Error("回滚已执行，但状态保存失败，请核对原记录，勿重复操作");
  return result;
}
