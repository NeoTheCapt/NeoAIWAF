"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Shield, LogIn } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useAuth } from "@/lib/auth/client";
import { getSupabaseBrowserClientAsync } from "@/lib/supabase-browser";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

const APP_NAME = "AI WAF安全平台";

function LoginLangSwitch() {
  const { lang, setLang, t } = useI18n();
  return (
    <div
      role="group"
      aria-label={t.nav.language}
      className="grid grid-cols-2 gap-1 rounded-md border border-line bg-raised/60 p-1"
    >
      {(["zh-CN", "en-US"] as const).map((l) => (
        <button
          key={l}
          type="button"
          onClick={() => setLang(l)}
          className={cn(
            "rounded px-3 py-1 text-[11px] font-medium transition-colors duration-150",
            lang === l ? "bg-phosphor/15 text-phosphor" : "text-muted-foreground hover:text-foreground"
          )}
        >
          {l === "zh-CN" ? "中文" : "EN"}
        </button>
      ))}
    </div>
  );
}

export default function LoginPage() {
  const router = useRouter();
  const { profile, refreshProfile } = useAuth();
  const { t } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // 已登录则直接进入平台
  useEffect(() => {
    if (profile) router.replace("/");
  }, [profile, router]);

  const onLogin = async () => {
    if (!email || !password || loading) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const client = await getSupabaseBrowserClientAsync();
      const { error } = await client.auth.signInWithPassword({ email, password });
      if (error) {
        void fetch("/api/auth/event", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ event: "login_failed", email }),
        }).catch(() => undefined);
        setErrorMsg(t.auth.loginFailed);
        return;
      }
      await refreshProfile();
      router.replace("/");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-background grid-texture px-4">
      {/* 右上角语言切换 */}
      <div className="absolute right-4 top-4">
        <LoginLangSwitch />
      </div>

      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-phosphor/30 bg-phosphor/10">
            <Shield className="h-6 w-6 text-phosphor" strokeWidth={1.8} />
          </div>
          <h1 className="mt-4 text-lg font-semibold tracking-wide text-foreground">
            NeoAIWAF
          </h1>
          <p className="mt-1 text-[11px] font-mono uppercase tracking-[0.2em] text-muted-foreground">
            {APP_NAME} · {t.auth.consoleTagline}
          </p>
        </div>

        <div className="rounded-lg border border-line bg-panel p-6">
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void onLogin();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="login-email" className="text-xs text-muted-foreground">
                {t.auth.email}
              </Label>
              <Input
                id="login-email"
                type="email"
                autoComplete="email"
                placeholder={t.auth.emailPlaceholder}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="border-line bg-raised font-mono text-[12.5px]"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="login-password" className="text-xs text-muted-foreground">
                {t.auth.password}
              </Label>
              <Input
                id="login-password"
                type="password"
                autoComplete="current-password"
                placeholder={t.auth.passwordPlaceholder}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="border-line bg-raised font-mono text-[12.5px]"
                required
              />
            </div>
            {errorMsg ? <p className="text-xs text-signal-red">{errorMsg}</p> : null}
            <Button
              type="submit"
              disabled={loading || !email || !password}
              className="w-full bg-phosphor font-medium text-[#06251f] hover:bg-phosphor/90"
            >
              <LogIn className="mr-1.5 h-3.5 w-3.5" />
              {loading ? t.common.loading : t.auth.signInButton}
            </Button>
          </form>
        </div>

        <p className="mt-5 text-center text-[10.5px] font-mono uppercase tracking-widest text-muted-foreground/60">
          {t.auth.secureFooter}
        </p>
      </div>
    </div>
  );
}
