/** 按字节流增量解码，支持跨分块的 UTF-8 字符和三种换行。长行只扫描新增部分。 */
async function* responseLines(response: Response, signal?: AbortSignal): AsyncGenerator<string> {
  if (!response.body) throw new Error("上游响应无数据流");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const cancel = () => { void reader.cancel().catch(() => undefined); };
  const fragments: string[] = [];
  let skipLF = false;
  let finished = false;
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    while (!signal?.aborted) {
      const { done, value } = await reader.read();
      finished = done;
      if (signal?.aborted) return;
      const chunk = decoder.decode(value, { stream: !done });
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        const char = chunk[i];
        if (skipLF) {
          skipLF = false;
          if (char === "\n") {
            start = i + 1;
            continue;
          }
        }
        if (char !== "\n" && char !== "\r") continue;
        skipLF = char === "\r";
        const part = chunk.slice(start, i);
        yield fragments.length ? fragments.join("") + part : part;
        fragments.length = 0;
        start = i + 1;
        if (signal?.aborted) return;
      }
      if (start < chunk.length) fragments.push(chunk.slice(start));
      if (done) {
        if (fragments.length) yield fragments.join("");
        return;
      }
    }
  } finally {
    signal?.removeEventListener("abort", cancel);
    if (!finished) await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

interface DataEvent {
  payload: string;
  json?: unknown;
}

/** 只解析一次 JSON。嵌套对象的右花括号可能恰好在行末，解析不完整时继续合并后续 data 行。 */
function decodeEvent(payload: string): DataEvent {
  if (payload.startsWith("{") && payload.endsWith("}")) {
    try {
      return { payload, json: JSON.parse(payload) };
    } catch { /* 等待分隔空行，格式仍有误时交给调用方处理 */ }
  }
  return { payload };
}

/** 按空行合并多行数据。完整的单行 JSON 及 [DONE] 无需等待下一次网络读取。 */
export async function* dataEvents(response: Response, signal?: AbortSignal): AsyncGenerator<DataEvent> {
  const data: string[] = [];
  for await (const line of responseLines(response, signal)) {
    if (line === "") {
      if (data.length) yield decodeEvent(data.join("\n").trim());
      data.length = 0;
    } else if (line.startsWith("data:") || line === "data") {
      const value = line.slice(5).replace(/^ /, "");
      if (!data.length) {
        const event = decodeEvent(value.trim());
        if (event.json !== undefined || event.payload === "[DONE]" || event.payload === "ping") {
          yield event;
          continue;
        }
      }
      data.push(value);
    }
  }
  if (!signal?.aborted && data.length) yield decodeEvent(data.join("\n").trim());
}

export async function* dataLines(response: Response, signal?: AbortSignal): AsyncGenerator<string> {
  for await (const event of dataEvents(response, signal)) yield event.payload;
}
