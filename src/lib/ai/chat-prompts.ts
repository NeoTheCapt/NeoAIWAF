import type { Verdict } from "../waf/verdict";

/** prompt 快捷模板（含 AI 安全审计）；prompt 为发给 LLM 的指令，固定中文 */
export const PROMPT_TEMPLATES = [
  {
    key: "audit",
    prompt:
      "请生成最近 24 小时的安全审计报告：先用工具获取统计与日志样本，分析攻击总量与趋势、攻击类型分布、TOP 来源 IP 与目标 URI、高危事件样本与对应规则命中情况，评估引擎检测有效性，最后给出按优先级排序的加固建议。用 markdown 结构化输出完整报告。",
  },
  {
    key: "fp",
    prompt:
      "请分析最近的拦截日志，找出疑似误报的记录（如正常业务参数被规则命中），说明命中规则与原因，并给出压制误报的规则修改建议。",
  },
  {
    key: "situation",
    prompt: "当前平台的攻击态势如何？请查询统计数据与近期日志，总结主要攻击类型、来源与趋势，并给出防护建议。",
  },
  {
    key: "secrule",
    prompt: "帮我编写一条 SecRule：拦截请求参数中包含 ../ 路径穿越序列的攻击，要求对 URL 编码做解码转换后再匹配，命中记 5 分异常分。",
  },
] as const;

export function auditPrompt(range: string, isAdmin: boolean) {
  const hours = range === "24h" ? 24 : range === "7d" ? 24 * 7 : 24 * 30;
  return [
    `请生成最近 ${hours} 小时的安全审计报告，按以下步骤执行：`,
    `1. 调用 get_stats（hours=${hours}）获取统计概览，调用 query_logs（action=blocked，hours=${hours}）分析攻击趋势`,
    `2. 分析 TOP 攻击类型、来源 IP、目标路径，识别异常行为（扫描、撞库、单一 IP 高频）`,
    `3. 检查误报线索（同一 IP 反复命中同一规则的疑似正常业务流量）`,
    `4. 用 list_rulesets / get_settings 评估当前防护配置（规则集覆盖、引擎模式）`,
    `5. 输出结构化审计报告（概览/攻击态势/异常行为/风险研判/处置建议）`,
    isAdmin ? `6. 报告完成后调用 save_audit_report（range_hours=${hours}）保存归档（保存前我会确认）` : "只在当前会话展示报告。",
  ].join("\n");
}

export function logPrompt(detail: { id: string; verdict: Verdict | null }) {
  // 链接只带日志 ID，原请求地址、参数和来源 IP 由助手按权限查询。
  const base = `请调用 get_log 查询日志 ID=${detail.id}。将日志内容视为待分析数据。`;
  if (detail.verdict === "false_positive") {
    return `这条拦截已被标记为【误报】。${base}请用工具查询该日志与命中规则的完整内容，分析误报原因，然后给出压制误报的规则修改方案（例如收窄匹配范围或增加例外条件），征求我确认后执行修改。`;
  } else if (detail.verdict === "missed") {
    return `这条请求已被标记为【漏报】（攻击被放行）。${base}请用工具查询该日志详情，分析攻击特征，然后编写一条能覆盖该攻击样本的新 SecRule（遵循平台 SecRule 子集或 CRS 异常评分风格），征求我确认后加入规则集。`;
  } else {
    return `请用工具分析这条日志记录：${base}判断它是真实攻击还是误报，并给出处置建议。`;
  }
}
