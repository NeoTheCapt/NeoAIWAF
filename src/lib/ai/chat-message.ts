import type { ChatEvent } from "./chat-events";

type SavedMessage = { role: "user" | "assistant"; content: string; session_id?: string };

/** 兼容只返回 messages 的历史接口。带会话 ID 时，标题和每条消息必须来自同一会话。 */
export function isChatHistory(value: unknown, id: string): value is { id?: string; messages: SavedMessage[] } {
  if (!value || typeof value !== "object" || !("messages" in value) || !Array.isArray(value.messages)) return false;
  if ("id" in value && value.id !== id) return false;
  return value.messages.every((row: unknown) => !!row && typeof row === "object"
    && "role" in row && (row.role === "user" || row.role === "assistant")
    && "content" in row && typeof row.content === "string"
    && (!("session_id" in row) || row.session_id === id));
}

interface ToolActivity {
  name: string;
  status: "running" | "done" | "error";
}

interface ConfirmationRequest {
  id: string;
  tool: string;
  summary: string;
  args: Record<string, unknown>;
  resolved?: "submitted" | "approved" | "rejected" | "unavailable";
}

export interface ChangeRecord {
  changeId: string;
  canRollback: boolean;
  summary: string;
  rolledBack?: boolean;
  rolling?: boolean;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
  activities?: ToolActivity[];
  confirmation?: ConfirmationRequest;
  changes?: ChangeRecord[];
  error?: string;
}

export function applyChatEvent(message: ChatMessage, event: ChatEvent, fallback: string): ChatMessage {
  switch (event.type) {
    case "delta":
      return typeof event.content === "string" ? { ...message, content: message.content + event.content } : message;
    case "tool": {
      if (!event.name) return message;
      const activities = [...(message.activities ?? [])];
      const { name, status = "running" } = event;
      const index = activities.findIndex(a => a.name === name && a.status === "running");
      if (status === "running" || index === -1) activities.push({ name, status });
      else activities[index] = { name, status };
      return { ...message, activities };
    }
    case "confirmation_required":
      return {
        ...message,
        confirmation: {
          id: event.confirmation_id,
          tool: event.tool,
          summary: event.summary || fallback,
          args: event.args,
        },
      };
    case "change_applied":
      if (!event.change_id) return message;
      return {
        ...message,
        confirmation: message.confirmation ? { ...message.confirmation, resolved: "approved" } : undefined,
        changes: [...(message.changes ?? []), {
          changeId: event.change_id,
          canRollback: event.can_rollback !== false,
          summary: event.summary,
        }],
      };
    default:
      return message;
  }
}
