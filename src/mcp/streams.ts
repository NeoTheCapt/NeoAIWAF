import { csvField, LOG_CSV_HEADERS, LOG_EXPORT_LIMIT } from "../lib/waf/log-csv";
import { consumeChat, type ChatEvent } from "../lib/ai/chat-events";
import { dataEvents } from "../lib/sse";
import { id } from "./definition";
import { isRecord, McpError, type Redactor } from "./security";

export type Confirmation = Extract<ChatEvent, { type: "confirmation_required" }>;
type Progress = (message: string) => void;

export async function readChat(
  response: Response, signal: AbortSignal, progress: Progress, initial?: string, onSession?: (id: string) => void,
) {
  let session_id = initial;
  let text = "";
  let confirmation: Confirmation | undefined;
  let change: Extract<ChatEvent, { type: "change_applied" }> | undefined;
  const activities: { name: string; status: string }[] = [];
  try {
    await consumeChat(response, event => {
      switch (event.type) {
        case "session":
          session_id = event.session_id;
          onSession?.(session_id);
          break;
        case "delta":
          if (!text) progress("正在接收 AI 回复");
          text += event.content;
          break;
        case "tool":
          if (activities.length >= 100) throw new McpError("对话工具事件过多");
          activities.push({ name: event.name, status: event.status });
          progress("助手工具进度已更新");
          break;
        case "confirmation_required":
          confirmation = event;
          break;
        case "change_applied":
          change = event;
          break;
      }
    }, "对话未正常完成", signal, initial ?? null);
    signal.throwIfAborted();
    if (!session_id) throw new McpError("未收到会话 ID");
  } catch {
    const hint = session_id ? "，会话 ID " + session_id : "";
    const applied = change ? "。操作已执行，变更 ID " + change.change_id + "，请勿重复提交" : "，请先核对会话和变更记录";
    throw new McpError("AI 对话未正常结束" + hint + applied);
  }
  return { session_id, text, activities, confirmation, change };
}

/** 旧审计流使用 event + data，完成必须收到服务端持久化后的 report_id。 */
export async function readAudit(response: Response, signal: AbortSignal, progress: Progress) {
  let report = "";
  for await (const { json: item } of dataEvents(response, signal)) {
    signal.throwIfAborted();
    if (!isRecord(item)) break;
    if (id.safeParse(item.report_id).success) return { report, report_id: item.report_id };
    if (typeof item.text !== "string") break;
    if (!report) progress("正在接收审计报告");
    report += item.text;
  }
  throw new McpError("审计报告未正常结束，请先检查历史归档");
}

/** 逐个切出完整单元格，正确保留引号内的逗号、换行和转义双引号。 */
function* csvRows(input: string) {
  let cursor = input.charCodeAt(0) === 0xfeff ? 1 : 0;
  const invalid = new McpError("日志 CSV 格式无效，请核对控制台版本");
  const delimiter = /[",\r\n]/g;
  let width: number | undefined;
  while (cursor < input.length) {
    const cells: string[] = [];
    while (true) {
      if (input[cursor] === '"') {
        const start = ++cursor;
        while (true) {
          cursor = input.indexOf('"', cursor);
          if (cursor === -1) throw invalid;
          if (input[cursor + 1] !== '"') break;
          cursor += 2;
        }
        cells.push(input.slice(start, cursor).replaceAll('""', '"'));
        cursor++;
      } else {
        delimiter.lastIndex = cursor;
        const end = delimiter.exec(input)?.index ?? input.length;
        cells.push(input.slice(cursor, end));
        cursor = end;
      }
      if (cursor === input.length) break;
      const separator = input[cursor++];
      if (separator === "\r" && input[cursor] === "\n") cursor++;
      if (separator === "\r" || separator === "\n") break;
      if (separator !== "," || cells.length >= (width ?? LOG_CSV_HEADERS.length)) throw invalid;
    }
    width ??= cells.length;
    if (cells.length !== width) throw invalid;
    yield cells;
  }
}

/** 按 CSV 单元格脱敏，并重新转义引号、换行和潜在公式。 */
export function redactCsv(input: string, redactor: Redactor, requestId?: string): string {
  const rows: string[] = [];
  let requestColumn = -1;
  const mismatch = new McpError("日志导出与 request_id 筛选不一致，请核对控制台版本");
  for (const cells of csvRows(input)) {
    // 首行为字段名，控制台最多导出 5000 条日志。
    if (rows.length > LOG_EXPORT_LIMIT) throw new McpError("日志 CSV 超过 " + LOG_EXPORT_LIMIT + " 条，请缩小查询范围");
    if (requestId !== undefined) {
      if (!rows.length) {
        const indices = cells.flatMap((name, i) => ["请求ID", "request_id"].includes(name.trim()) ? [i] : []);
        if (indices.length !== 1) throw mismatch;
        requestColumn = indices[0];
      } else {
        const value = cells[requestColumn];
        if (value !== requestId && !(requestId.startsWith("-") && value === "'" + requestId)) throw mismatch;
      }
    }
    rows.push(cells.map(value => csvField(redactor.text(value))).join(","));
  }
  if (!rows.length) throw new McpError("日志 CSV 缺少表头，请核对控制台版本");
  return "\ufeff" + rows.join("\r\n");
}
