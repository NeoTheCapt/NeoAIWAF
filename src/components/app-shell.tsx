"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Shield,
  LayoutDashboard,
  Globe,
  ScrollText,
  FileSearch,
  Sparkles,
  MessageSquareText,
  Settings,
  Activity,
} from "lucide-react";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "态势总览", icon: LayoutDashboard },
  { href: "/apps", label: "应用接入", icon: Globe },
  { href: "/rules", label: "规则管理", icon: Shield },
  { href: "/logs", label: "日志中心", icon: ScrollText },
  { href: "/audit", label: "AI 审计", icon: FileSearch },
  { href: "/chat", label: "AI 助手", icon: MessageSquareText },
  { href: "/settings", label: "平台配置", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();

  return (
    <div className="flex min-h-screen bg-background">
      {/* 侧边导航 */}
      <aside className="fixed inset-y-0 left-0 z-40 flex w-56 flex-col border-r border-sidebar-border bg-sidebar">
        <div className="flex h-14 items-center gap-2.5 border-b border-sidebar-border px-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10">
            <Shield className="h-4.5 w-4.5 text-phosphor" />
          </div>
          <div>
            <div className="text-[13px] font-semibold tracking-wide text-foreground">
              AEGIS AI WAF
            </div>
            <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
              ModSecurity Engine
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-3">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "group flex items-center gap-2.5 rounded-md border-l-2 px-3 py-2 text-[13px] transition-colors duration-150",
                  active
                    ? "border-phosphor bg-sidebar-accent text-foreground"
                    : "border-transparent text-sidebar-foreground hover:bg-sidebar-accent/60 hover:text-foreground"
                )}
              >
                <item.icon
                  className={cn(
                    "h-4 w-4",
                    active ? "text-phosphor" : "text-muted-foreground group-hover:text-foreground"
                  )}
                />
                {item.label}
                {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-phosphor" />}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-sidebar-border px-4 py-3">
          <div className="flex items-center gap-2 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
            <Activity className="h-3.5 w-3.5 text-phosphor" />
            <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-phosphor" />
            Engine Online
          </div>
        </div>
      </aside>

      {/* 主内容区 */}
      <main className="ml-56 min-h-screen flex-1">
        <div className="grid-texture min-h-screen px-6 py-5">{children}</div>
      </main>
    </div>
  );
}
