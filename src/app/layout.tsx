import type { Metadata } from "next";
import "./globals.css";
import { AppShell } from "@/components/app-shell";
import { I18nProvider } from "@/lib/i18n";
import { SupabaseConfigProvider } from "@/lib/supabase-config-inject";
import { AuthProvider } from "@/lib/auth/client";
import { Toaster } from "@/components/ui/sonner";

export const metadata: Metadata = {
  title: "NeoAIWAF · AI-Powered Web Application Firewall",
  description:
    "AI-powered WAF platform on a ModSecurity-compatible engine with OWASP CRS: reverse-proxy onboarding, rule management, log auditing, AI analysis · 基于 ModSecurity 兼容引擎与 OWASP CRS 的 AI 增强 Web 应用防火墙平台",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN" className="dark">
      <body className="antialiased">
        <I18nProvider>
          <SupabaseConfigProvider>
            <AuthProvider>
              <AppShell>{children}</AppShell>
            </AuthProvider>
          </SupabaseConfigProvider>
          <Toaster position="top-right" theme="dark" />
        </I18nProvider>
      </body>
    </html>
  );
}
