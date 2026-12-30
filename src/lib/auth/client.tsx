"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { toast } from "sonner";
import { useI18n } from "@/lib/i18n";
import { useSupabaseConfig } from "@/lib/supabase-config-inject";
import { installSessionFetch } from "./session-fetch";

export interface AuthProfile {
  userId: string;
  email: string;
  fullName: string | null;
  role: "admin" | "analyst";
  status: string;
}

interface AuthState {
  /** null=加载中, false=未登录 */
  profile: AuthProfile | null | false;
  failure: "disabled" | "expired" | "unavailable" | null;
  retrySession: () => void;
  logout: () => Promise<void>;
  loggingOut: boolean;
}

const AuthContext = createContext<AuthState>({
  profile: null,
  failure: null,
  retrySession: () => {},
  logout: async () => {},
  loggingOut: false,
});

export const useAuth = () => useContext(AuthContext);
const LOGIN_PATH = "/login";

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const { client, failed } = useSupabaseConfig();
  const { t } = useI18n();
  const [profile, setProfile] = useState<AuthState["profile"]>(null);
  const [failure, setFailure] = useState<AuthState["failure"]>(null);
  const [attempt, setAttempt] = useState(0);
  const [loggingOut, setLoggingOut] = useState(false);
  const tokenRef = useRef<string | null>(null);
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (!client) {
      setProfile(failed ? false : null);
      return;
    }
    let pending: AbortController | undefined;

    function clearSession() {
      pending?.abort();
      tokenRef.current = null;
      setProfile(false);
    }

    function rejectSession(reason: "expired" | "disabled") {
      clearSession();
      setFailure(reason);
      void client?.auth.signOut({ scope: "local" }).catch(() => undefined);
    }

    const uninstall = installSessionFetch(() => tokenRef.current, () => rejectSession("expired"));

    async function syncSession(token: string, signIn: boolean, signal: AbortSignal) {
      try {
        const response = await fetch("/api/auth/session", {
          method: signIn ? "POST" : "GET",
          mode: "same-origin",
          cache: "no-store",
          headers: { "x-session": token },
          signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
        });
        if (signal.aborted) return;
        if (response.status === 401 || response.status === 403) {
          rejectSession(response.status === 403 ? "disabled" : "expired");
          return;
        }
        const json = await response.json();
        if (signal.aborted) return;
        if (!response.ok || !json.success || !json.data) throw new Error("会话同步失败");
        setProfile(json.data);
      } catch {
        if (signal.aborted) return;
        // 网络或服务暂不可用时保留 Supabase 会话，可重试校验。
        clearSession();
        setFailure("unavailable");
      }
    }

    // INITIAL_SESSION 同时覆盖首次加载和重试，避免 getSession 与登录事件互相覆盖。
    const { data } = client.auth.onAuthStateChange((event, session) => {
      if (!session) {
        clearSession();
        return;
      }
      const token = session.access_token;
      if (tokenRef.current === token) return;
      pending?.abort();
      pending = new AbortController();
      tokenRef.current = token;
      setFailure(null);
      if (event !== "TOKEN_REFRESHED") setProfile(null);
      void syncSession(token, event === "SIGNED_IN", pending.signal);
    });
    return () => {
      pending?.abort();
      tokenRef.current = null;
      data.subscription.unsubscribe();
      uninstall();
    };
  }, [client, failed, attempt]);

  useEffect(() => {
    if (profile === null) return;
    if (profile === false && pathname !== LOGIN_PATH) router.replace(LOGIN_PATH);
    else if (profile && pathname === LOGIN_PATH) router.replace("/");
  }, [profile, pathname, router]);

  const logout = useCallback(async () => {
    if (!client || loggingOut) return;
    setLoggingOut(true);
    try {
      const token = tokenRef.current;
      if (token) {
        await fetch("/api/auth/session", {
          method: "DELETE",
          mode: "same-origin",
          headers: { "x-session": token },
          signal: AbortSignal.timeout(3000),
        }).catch(() => undefined);
      }
      if (tokenRef.current !== token) return;
      const { error } = await client.auth.signOut();
      if (error) throw error;
      setFailure(null);
    } catch {
      toast.error(t.auth.logoutFailed);
    } finally {
      setLoggingOut(false);
    }
  }, [client, loggingOut, t.auth.logoutFailed]);

  function retrySession() {
    setFailure(null);
    setProfile(null);
    setAttempt(value => value + 1);
  }

  return (
    <AuthContext.Provider value={{ profile, failure, retrySession, logout, loggingOut }}>
      {children}
    </AuthContext.Provider>
  );
}
