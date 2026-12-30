/** 匹配修饰符分组的结束位置，跳过字符类、转义和嵌套分组。 */
function groupEnd(pattern: string, start: number): number {
  let depth = 1;
  let inClass = false;
  for (let i = start; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") i++;
    else if (inClass) inClass = ch !== "]";
    else if (ch === "[") inClass = true;
    else if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return i;
  }
  return -1;
}

/** 转换随附 CRS 里使用的 PCRE 写法，保留存储原文与捕获组编号。 */
export function compileRulePattern(pattern: string): RegExp | null {
  // 一次处理整个转义，避免把已经转义过的反斜杠当成下一条指令。
  let source = pattern.replace(/\\(?:x\{([0-9a-fA-F]{1,4})\}|[\s\S])/g, (escape, hex?: string) => {
    if (hex) return "\\u" + hex.padStart(4, "0");
    if (escape === "\\z") return "(?![\\s\\S])";
    return escape;
  });
  const prefix = /^(\^?)\(\?([ims]+)([):])/.exec(source);
  let flags = "";
  if (prefix) {
    const [opening, anchor, modifiers, delimiter] = prefix;
    if (delimiter === ")") {
      flags = modifiers;
      source = anchor + source.slice(opening.length);
    } else if (modifiers === "i") {
      // Node 20/22 尚不支持局部修饰符。仅当组外没有大小写敏感内容时才提升 i。
      const end = groupEnd(source, opening.length);
      if (end >= 0 && /^[.*?+$^0-9\\{}]*$/.test(source.slice(end + 1))) {
        flags = "i";
        source = anchor + "(?:" + source.slice(opening.length);
      }
    }
  }
  try {
    return new RegExp(source, flags);
  } catch {
    return null;
  }
}
