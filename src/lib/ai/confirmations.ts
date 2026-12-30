import { randomUUID } from "node:crypto";
import type { ChatMessage } from "@/lib/llm/provider";
import type { PreparedWrite } from "./tools";

interface ConfirmationDetails {
  userId: string;
  sessionId?: string;
  prepared: PreparedWrite;
  messages: ChatMessage[];
}

export interface PendingConfirmation extends ConfirmationDetails {
  id: string;
  expiresAt: number;
}

const ttl = 10 * 60_000;
type Entry = { pending: PendingConfirmation; timer: NodeJS.Timeout };

// 聊天和确认是两个独立的 Next 路由入口。在同一个 Node 进程内共享待确认项。
const storeKey = Symbol.for("neoaiwaf.pendingConfirmations");
const shared = globalThis as typeof globalThis & { [storeKey]?: Map<string, Entry> };
const entries = shared[storeKey] ??= new Map<string, Entry>();

export function queueConfirmation(details: ConfirmationDetails) {
  const id = randomUUID();
  const pending = { ...details, id, expiresAt: Date.now() + ttl };
  const timer = setTimeout(() => entries.delete(id), ttl).unref();
  entries.set(id, { pending, timer });
  return pending;
}

export function getPendingConfirmation(id: string): PendingConfirmation | null {
  const entry = entries.get(id);
  if (!entry) return null;
  if (entry.pending.expiresAt > Date.now()) return entry.pending;
  clearTimeout(entry.timer);
  entries.delete(id);
  return null;
}

/** 会话和功能开关的异步检查完成后，同步核对并领取一次。 */
export function consumeConfirmation(pending: PendingConfirmation): boolean {
  const entry = entries.get(pending.id);
  if (!entry || entry.pending !== pending) return false;
  clearTimeout(entry.timer);
  entries.delete(pending.id);
  return pending.expiresAt > Date.now();
}
