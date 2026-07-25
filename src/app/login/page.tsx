"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Shield, Mail, Lock, Loader2 } from "lucide-react";
import { getSupabaseBrowserClientWithRetry } from "@/lib/supabase-browser";
import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

const APP_ICON_URL =
  "https://coze-coding-project.tos.coze.site/coze_storage_7597611716546318372/image/generate_image_48f5f124-9070-4502-a1ff-b7227f28f357.jpeg?sign=1802971761-b4d7bf66b1-0-c24eb0dcbcd5942b974cbe4b1e3eac69aefee2e2a28370d52dd995e14e31cc49";

export default function LoginPage() {
  const { t } = useI18n();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const reportLoginFailed = (targetEmail: string, detail: string) => {
    void fetch("/api/auth/event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event: "login_failed", email: targetEmail, detail }),
    }).catch(() => undefined);
  };

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const supabase = await getSupabaseBrowserClientWithRetry();
      const { error: signInError } = await supabase.auth.signInWithPassword({ email, password });
      if (signInError) {
        reportLoginFailed(email, signInError.message);
        setError(t.auth.loginFailed);
        return;
      }
      router.replace("/");
    } catch {
      setError(t.auth.loginFailed);
    } finally {
      setLoading(false);
    }
  };

  const handleSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setNotice(null);
    if (password.length < 6) {
      setError(t.auth.passwordTooShort);
      setLoading(false);
      return;
    }
    try {
      const supabase = await getSupabaseBrowserClientWithRetry();
      const { data, error: signUpError } = await supabase.auth.signUp({
        email,
        password,
        options: { data: { full_name: fullName || undefined } },
      });
      if (signUpError) {
        setError(signUpError.message);
        return;
      }
      if (data.session) {
        // 邮箱验证已关闭（auto confirm）→ 直接登录成功
        router.replace("/");
        return;
      }
      setNotice(t.auth.registerCheckEmail);
    } catch {
      setError(t.auth.registerFailed);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grid-texture flex min-h-screen items-center justify-center bg-background px-4">
      <div className="w-full max-w-sm">
        {/* 品牌区 */}
        <div className="mb-6 flex flex-col items-center gap-3">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src={APP_ICON_URL}
            alt="NeoAIWAF"
            className="h-14 w-14 rounded-lg border border-phosphor/30 object-cover"
          />
          <div className="text-center">
            <div className="text-[17px] font-semibold tracking-wide text-foreground">NEOAIWAF</div>
            <div className="mt-0.5 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
              {t.auth.consoleTagline}
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-sidebar-border bg-card/80 p-5">
          <Tabs defaultValue="signin" className="w-full">
            <TabsList className="mb-4 grid w-full grid-cols-2">
              <TabsTrigger value="signin">{t.auth.signInTab}</TabsTrigger>
              <TabsTrigger value="signup">{t.auth.signUpTab}</TabsTrigger>
            </TabsList>

            <TabsContent value="signin">
              <form onSubmit={handleSignIn} className="space-y-3">
                <div className="relative">
                  <Mail className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    type="email"
                    required
                    autoComplete="email"
                    placeholder={t.auth.emailPlaceholder}
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="pl-8"
                  />
                </div>
                <div className="relative">
                  <Lock className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    type="password"
                    required
                    autoComplete="current-password"
                    placeholder={t.auth.passwordPlaceholder}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="pl-8"
                  />
                </div>
                {error && <div className="font-mono text-[11px] text-rose-400">{error}</div>}
                <Button type="submit" disabled={loading} className="w-full">
                  {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  {t.auth.signInButton}
                </Button>
              </form>
            </TabsContent>

            <TabsContent value="signup">
              <form onSubmit={handleSignUp} className="space-y-3">
                <Input
                  type="text"
                  autoComplete="name"
                  placeholder={t.auth.fullNamePlaceholder}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                />
                <div className="relative">
                  <Mail className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    type="email"
                    required
                    autoComplete="email"
                    placeholder={t.auth.emailPlaceholder}
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="pl-8"
                  />
                </div>
                <div className="relative">
                  <Lock className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    type="password"
                    required
                    autoComplete="new-password"
                    placeholder={t.auth.newPasswordPlaceholder}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="pl-8"
                  />
                </div>
                {error && <div className="font-mono text-[11px] text-rose-400">{error}</div>}
                {notice && <div className="font-mono text-[11px] text-phosphor">{notice}</div>}
                <Button type="submit" disabled={loading} className="w-full">
                  {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  {t.auth.signUpButton}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
        </div>

        <div className="mt-4 flex items-center justify-center gap-2 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
          <Shield className="h-3 w-3 text-phosphor" />
          {t.auth.secureFooter}
        </div>
      </div>
    </div>
  );
}
