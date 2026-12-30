"use client";

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadSupabaseBrowserClient } from "./supabase-browser";

interface SupabaseConfigState {
  client: SupabaseClient | null;
  failed: boolean;
  retry: () => void;
}

const SupabaseConfigContext = createContext<SupabaseConfigState>({
  client: null,
  failed: false,
  retry: () => {},
});

export function useSupabaseConfig() {
  return useContext(SupabaseConfigContext);
}

export function SupabaseConfigProvider({ children }: { children: ReactNode }) {
  const [client, setClient] = useState<SupabaseClient | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    let disposed = false;
    void loadSupabaseBrowserClient(controller.signal)
      .then(value => { if (!disposed) setClient(value); })
      .catch(() => { if (!disposed) setFailed(true); })
      .finally(() => clearTimeout(timer));
    return () => {
      disposed = true;
      clearTimeout(timer);
      controller.abort();
    };
  }, [attempt]);

  function retry() {
    if (!failed) return;
    setFailed(false);
    setAttempt(n => n + 1);
  }

  return (
    <SupabaseConfigContext.Provider value={{ client, failed, retry }}>
      {children}
    </SupabaseConfigContext.Provider>
  );
}
