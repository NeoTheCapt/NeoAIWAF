"use client";

import { createContext, useContext, useEffect, useState, useSyncExternalStore } from "react";
import { toast } from "sonner";
import { ChatClient } from "@/lib/ai/chat-client";
import { useI18n } from "@/lib/i18n";

const ChatContext = createContext<ChatClient | null>(null);

export function ChatProvider({ userId, children }: { userId: string; children: React.ReactNode }) {
  const { t } = useI18n();
  const [client] = useState(() => new ChatClient(userId, t.chat, toast));
  useEffect(() => { client.setLabels(t.chat); }, [client, t.chat]);
  useEffect(() => () => client.dispose(), [client]);
  return <ChatContext.Provider value={client}>{children}</ChatContext.Provider>;
}

export function useChat() {
  const client = useContext(ChatContext);
  if (!client) throw new Error("useChat 必须在 ChatProvider 内使用");
  const state = useSyncExternalStore(client.subscribe, client.getSnapshot, client.getSnapshot);
  return { client, state };
}
