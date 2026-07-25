"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { getSupabaseBrowserClient, getSupabaseBrowserClientWithRetry } from "@/lib/supabase-browser";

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
  accessToken: string | null;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
}

const AuthContext = createContext<AuthState>({
  profile: null,
  accessToken: null,
  logout: async () => {},
  refreshProfile: async () => {},
});

export const useAuth = () => useContext(AuthContext);

const LOGIN_PATH = "/login";

/** 对 /api/ 请求统一注入 x-session，401 时跳登录页（/api/supabase-config 等公开端点除外） */
function installFetchInterceptor(getToken: () => string | null, onUnauthorized: () => void) {
  const original = window.fetch;
  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const isApi = url.startsWith("/api/") || url.includes(`${window.location.origin}/api/`);
    if (isApi && !url.includes("/api/supabase-config")) {
      const token = getToken();
      if (token) {
        const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
        if (!headers.has("x-session")) headers.set("x-session", token);
        init = { ...init, headers };
      }
    }
    const response = await original(input, init);
    if (isApi && response.status === 401 && !url.includes("/api/auth/")) {
      onUnauthorized();
    }
    return response;
  };
  return () => {
    window.fetch = original;
  };
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [profile, setProfile] = useState<AuthProfile | null | false>(null);
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const tokenRef = useRef<string | null>(null);
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    tokenRef.current = accessToken;
  }, [accessToken]);

  const syncProfile = useCallback(async (token: string): Promise<AuthProfile | false> => {
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "x-session": token, "Content-Type": "application/json" },
      });
      const json = await res.json();
      if (res.ok && json.success) return json.data as AuthProfile;
      return false;
    } catch {
      return false;
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    let unsubscribe: (() => void) | undefined;

    void getSupabaseBrowserClientWithRetry().then((supabase) => {
      if (cancelled) return;

      supabase.auth.getSession().then(async ({ data }) => {
        if (cancelled) return;
        const token = data.session?.access_token ?? null;
        if (!token) {
          setProfile(false);
          return;
        }
        setAccessToken(token);
        const p = await syncProfile(token);
        if (cancelled) return;
        if (!p) {
          // 账号被禁用或同步失败 → 强制登出
          await supabase.auth.signOut();
          setAccessToken(null);
          setProfile(false);
          return;
        }
        setProfile(p);
      });

      const { data: listener } = supabase.auth.onAuthStateChange((_event, session) => {
        const token = session?.access_token ?? null;
        setAccessToken(token);
        if (!token) setProfile(false);
      });
      unsubscribe = () => listener.subscription.unsubscribe();
    }).catch(() => {
      if (!cancelled) setProfile(false);
    });

    return () => {
      cancelled = true;
      unsubscribe?.();
    };
  }, [syncProfile]);

  // fetch 拦截器
  useEffect(() => {
    const uninstall = installFetchInterceptor(
      () => tokenRef.current,
      () => {
        setProfile(false);
        setAccessToken(null);
        if (window.location.pathname !== LOGIN_PATH) {
          window.location.href = LOGIN_PATH;
        }
      }
    );
    return uninstall;
  }, []);

  // 路由守卫：未登录访问受保护页 → /login；已登录访问 /login → 首页
  useEffect(() => {
    if (profile === null) return; // 加载中
    if (profile === false && pathname !== LOGIN_PATH) {
      router.replace(LOGIN_PATH);
    } else if (profile !== false && pathname === LOGIN_PATH) {
      router.replace("/");
    }
  }, [profile, pathname, router]);

  const logout = useCallback(async () => {
    const token = tokenRef.current;
    if (token) {
      await fetch("/api/auth/event", {
        method: "POST",
        headers: { "x-session": token, "Content-Type": "application/json" },
        body: JSON.stringify({ event: "logout" }),
      }).catch(() => undefined);
    }
    await getSupabaseBrowserClient().auth.signOut();
    setAccessToken(null);
    setProfile(false);
    router.replace(LOGIN_PATH);
  }, [router]);

  const refreshProfile = useCallback(async () => {
    const token = tokenRef.current;
    if (!token) return;
    const p = await syncProfile(token);
    setProfile(p);
  }, [syncProfile]);

  return (
    <AuthContext.Provider value={{ profile, accessToken, logout, refreshProfile }}>
      {children}
    </AuthContext.Provider>
  );
}
