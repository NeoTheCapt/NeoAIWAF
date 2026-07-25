import type { Metadata } from "next";
import "./globals.css";
import { AppShell } from "@/components/app-shell";
import { Toaster } from "@/components/ui/sonner";

export const metadata: Metadata = {
  title: "Aegis AI WAF · 智能 Web 应用防火墙",
  description:
    "基于 ModSecurity 引擎与 AI 增强的 Web 应用防火墙平台：反代接入、规则管理、日志审计、AI 分析",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN" className="dark">
      <body className="antialiased">
        <AppShell>{children}</AppShell>
        <Toaster position="top-right" theme="dark" />
      </body>
    </html>
  );
}
