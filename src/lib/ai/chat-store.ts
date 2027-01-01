// AI 助手会话持久化：会话 CRUD、消息落库、按保留天数惰性清理

import { getSupabaseClient } from "@/storage/database/supabase-client";

export interface ChatSessionRow {
  id: string;
  title: string;
  message_count: number;
  created_at: string;
  updated_at: string;
}

export interface ChatMessageRow {
  id: string;
  session_id: string;
  role: "user" | "assistant";
  content: string;
  created_at: string;
}

const DEFAULT_RETENTION_DAYS = 7;
const HISTORY_LIMIT = 30;

/** 读取会话保留天数（waf_settings.chat_retention_days，默认 7 天；<=0 视为永久保留） */
export async function getChatRetentionDays(): Promise<number> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("waf_settings")
    .select("value")
    .eq("key", "chat_retention_days")
    .maybeSingle();
  return retentionDays(data, Boolean(error));
}

// 仅在确认没有配置时采用默认值，读取异常或配置损坏时暂停清理。
export function retentionDays(row: { value: unknown } | null, failed: boolean): number {
  if (failed) return 0;
  if (!row) return DEFAULT_RETENTION_DAYS;
  if (typeof row.value !== "number" && typeof row.value !== "string") return 0;
  const days = Number(row.value);
  if (!Number.isSafeInteger(days) || days <= 0) return 0;
  const cutoff = new Date(Date.now() - days * 86_400_000);
  return Number.isFinite(cutoff.getTime()) ? days : 0;
}

/** 惰性清理过期会话（级联删除消息），在会话读写路径上调用 */
export async function cleanupExpiredSessions(): Promise<void> {
  const days = await getChatRetentionDays();
  if (days <= 0) return; // 0 = 永久保留
  const cutoff = new Date(Date.now() - days * 24 * 3600 * 1000).toISOString();
  const client = getSupabaseClient();
  const { error } = await client.from("chat_sessions").delete().lt("updated_at", cutoff);
  if (error) throw new Error(`清理过期会话失败: ${error.message}`);
}

export async function listSessions(): Promise<ChatSessionRow[]> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("chat_sessions")
    .select("id, title, message_count, created_at, updated_at")
    .order("updated_at", { ascending: false })
    .limit(100);
  if (error) throw new Error(`查询会话列表失败: ${error.message}`);
  return (data ?? []) as ChatSessionRow[];
}

export async function createSession(title: string): Promise<ChatSessionRow> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("chat_sessions")
    .insert({ title: title.slice(0, 255) || "新会话" })
    .select("id, title, message_count, created_at, updated_at")
    .single();
  if (error) throw new Error(`创建会话失败: ${error.message}`);
  return data as ChatSessionRow;
}

export async function getSession(id: string): Promise<ChatSessionRow | null> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("chat_sessions")
    .select("id, title, message_count, created_at, updated_at")
    .eq("id", id)
    .maybeSingle();
  if (error) throw new Error(`查询会话失败: ${error.message}`);
  return (data as ChatSessionRow | null) ?? null;
}

export async function getSessionMessages(
  id: string,
  limit = HISTORY_LIMIT,
): Promise<ChatMessageRow[]> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("chat_messages")
    .select("id, session_id, role, content, created_at")
    .eq("session_id", id)
    .order("created_at", { ascending: false })
    .order("id", { ascending: false })
    .limit(limit);
  if (error) throw new Error(`查询会话消息失败: ${error.message}`);
  return ((data ?? []) as ChatMessageRow[]).reverse();
}

export async function deleteSession(id: string): Promise<boolean> {
  const client = getSupabaseClient();
  const { error, count } = await client
    .from("chat_sessions")
    .delete({ count: "exact" })
    .eq("id", id);
  if (error) throw new Error(`删除会话失败: ${error.message}`);
  return (count ?? 0) > 0;
}

/** 追加一条消息并维护会话元信息（updated_at / message_count / 首条用户消息生成标题） */
export async function appendMessage(
  sessionId: string,
  role: "user" | "assistant",
  content: string,
): Promise<void> {
  const client = getSupabaseClient();
  const { error } = await client
    .from("chat_messages")
    .insert({ session_id: sessionId, role, content });
  if (error) throw new Error(`写入会话消息失败: ${error.message}`);

  // 一条消息只插入一次。多个标签页同时续聊时，计数冲突仅重读元信息，不能重新插入正文。
  for (let attempt = 0; attempt < 5; attempt++) {
    const session = await getSession(sessionId);
    if (!session) throw new Error("会话不存在或已过期");
    const patch: Record<string, unknown> = {
      updated_at: new Date().toISOString(),
      message_count: session.message_count + 1,
    };
    if (role === "user" && session.message_count === 0) {
      const title = content.replace(/\s+/g, " ").trim().slice(0, 40);
      if (title) patch.title = title;
    }
    const { error: updateError, count } = await client
      .from("chat_sessions")
      .update(patch, { count: "exact" })
      .eq("id", sessionId)
      .eq("message_count", session.message_count);
    if (updateError || count === null) throw new Error("消息已保存，无法确认会话计数，请刷新后核对");
    if (count === 1) return;
  }
  throw new Error("消息已保存，会话正在被其他请求更新，请刷新后核对");
}
