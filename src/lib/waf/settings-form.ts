import { parseEngineMode } from "./mode";

export const formDefaults = {
  engine_mode: "on",
  paranoia_level: 1,
  anomaly_threshold: 5,
  ai_audit_enabled: true,
  log_retention_days: 30,
  chat_retention_days: 7,
  ai_max_tool_rounds: 8,
  ai_max_tokens: 4096,
  ai_temperature: 0.3,
  ai_context_messages: 30,
  ai_system_prompt: "",
  block_page_html: "",
  maintenance_page_html: "",
};

export type SettingsForm = typeof formDefaults;
export type SettingKey = keyof SettingsForm;
export const aiKeys = [
  "ai_max_tool_rounds", "ai_max_tokens", "ai_temperature", "ai_context_messages", "ai_system_prompt",
] as const satisfies readonly SettingKey[];
const adminKeys = new Set<string>([...aiKeys, "block_page_html", "maintenance_page_html"]);

const limits: Record<string, [number, number]> = {
  paranoia_level: [1, 4],
  anomaly_threshold: [1, 100],
  log_retention_days: [1, 365],
  chat_retention_days: [0, 365],
  ai_max_tool_rounds: [1, 20],
  ai_max_tokens: [256, 128000],
  ai_temperature: [0, 2],
  ai_context_messages: [5, 200],
};

function validNumber(key: SettingKey, value: number) {
  const [min, max] = limits[key];
  return Number.isFinite(value) && value >= min && value <= max && (key === "ai_temperature" || Number.isInteger(value));
}

export function readForm(values: Record<string, unknown>): SettingsForm {
  const result = { ...formDefaults };
  for (const key of Object.keys(formDefaults) as SettingKey[]) {
    const value = values[key];
    if (value == null) continue;
    if (key === "engine_mode") result.engine_mode = parseEngineMode(value) ?? "on";
    else if (typeof formDefaults[key] === "number") {
      const number = typeof value === "string" && value.trim() ? Number(value) : value;
      if (typeof number === "number" && validNumber(key, number)) Object.assign(result, { [key]: number });
    } else if (typeof formDefaults[key] === typeof value) Object.assign(result, { [key]: value });
  }
  return result;
}

type SettingRow = { key: SettingKey; value: string | number | boolean };

export function parseSettingsUpdate(body: unknown) {
  if (!body || typeof body !== "object") throw new Error("配置格式错误");
  const batch = "changes" in body;
  const changes = batch ? body.changes
    : "key" in body && typeof body.key === "string" && "value" in body ? { [body.key]: body.value } : null;
  if (!changes || typeof changes !== "object" || Array.isArray(changes)) throw new Error("配置格式错误");
  const rows: SettingRow[] = [];
  for (const [name, raw] of Object.entries(changes)) {
    if (!Object.hasOwn(formDefaults, name)) throw new Error("配置项不可编辑");
    const key = name as SettingKey;
    const value: unknown = key === "engine_mode" ? parseEngineMode(raw) : raw;
    if (typeof value !== typeof formDefaults[key]) throw new Error(`配置项 ${key} 的值无效`);
    if (typeof value === "number") {
      const [min, max] = limits[key];
      if (!validNumber(key, value)) {
        throw new Error(`配置项 ${key} 需要在 ${min} 到 ${max} 之间`);
      }
    }
    rows.push({ key, value: value as SettingRow["value"] });
  }
  if (!rows.length) throw new Error("没有需要保存的配置");
  return { rows, batch, adminOnly: rows.some(row => adminKeys.has(row.key)) };
}
