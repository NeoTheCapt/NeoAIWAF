import type { EvaluationResult, LogAction, ProtectedApp } from "./types";

export type EngineMode = "on" | "detection" | "off";

export function parseEngineMode(value: unknown): EngineMode | null {
  switch (value) {
    case "On": // 兼容已有种子数据
    case "on":
      return "on";
    case "detection":
    case "off":
      return value;
    default:
      return null;
  }
}

/** 全局仅检测优先于应用防护，应用自身的仅检测模式同样保留。 */
export function effectiveRuleMode(engine: EngineMode, app: ProtectedApp["mode"]) {
  if (engine === "off") return "off";
  return engine === "detection" || app === "detection" ? "detection" : "protection";
}

/** 两种接入方式共用同一日志动作，检测模式保留原本需要拦截的告警。 */
export function ruleAction(
  mode: ProtectedApp["mode"],
  result: Pick<EvaluationResult, "blocked" | "matches">,
): LogAction {
  if (mode === "protection" && result.blocked) return "blocked";
  return result.blocked || result.matches.length > 0 ? "detected" : "passed";
}
