"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Shield,
  LayoutDashboard,
  Globe,
  ScrollText,
  FileSearch,
  MessageSquareText,
  Settings,
  Activity,
  Menu,
  Users,
  ShieldCheck,
  LogOut,
  FileText,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { useI18n } from "@/lib/i18n";
import { useAuth } from "@/lib/auth/client";

const NAV_ITEMS = [
  { href: "/", key: "dashboard", icon: LayoutDashboard },
  { href: "/apps", key: "apps", icon: Globe },
  { href: "/rules", key: "rules", icon: Shield },
  { href: "/logs", key: "logs", icon: ScrollText },
  { href: "/audit", key: "audit", icon: FileSearch },
  { href: "/chat", key: "chat", icon: MessageSquareText },
  { href: "/settings", key: "settings", icon: Settings },
] as const;

const ADMIN_NAV_ITEMS = [
  { href: "/users", key: "users", icon: Users },
  { href: "/security-logs", key: "securityLogs", icon: ShieldCheck },
  { href: "/system-logs", key: "systemLogs", icon: FileText },
] as const;

function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex h-8 w-8 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10">
        <Shield className="h-4.5 w-4.5 text-phosphor" />
      </div>
      <div>
        <div className="text-[13px] font-semibold tracking-wide text-foreground">NEOAIWAF</div>
        <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
          ModSecurity Engine
        </div>
      </div>
    </div>
  );
}

function LangSwitch() {
  const { lang, setLang, t } = useI18n();
  return (
    <div
      role="group"
      aria-label={t.nav.language}
      className="mb-2 grid grid-cols-2 gap-1 rounded-md border border-sidebar-border bg-background/60 p-1"
    >
      {(["zh-CN", "en-US"] as const).map((l) => (
        <button
          key={l}
          type="button"
          onClick={() => setLang(l)}
          className={cn(
            "rounded px-2 py-1 text-[11px] font-medium transition-colors duration-150",
            lang === l
              ? "bg-phosphor/15 text-phosphor"
              : "text-muted-foreground hover:text-foreground"
          )}
        >
          {l === "zh-CN" ? "中文" : "EN"}
        </button>
      ))}
    </div>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const { t } = useI18n();
  const { profile } = useAuth();
  const isAdmin = profile !== null && profile !== false && profile.role === "admin";
  const items = [...NAV_ITEMS, ...(isAdmin ? ADMIN_NAV_ITEMS : [])];
  return (
    <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-3">
      <LangSwitch />
      {items.map((item) => {
        const active =
          item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onNavigate}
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
            {t.nav[item.key as keyof typeof t.nav]}
            {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-phosphor" />}
          </Link>
        );
      })}
    </nav>
  );
}

function UserPanel() {
  const { t } = useI18n();
  const { profile, logout } = useAuth();
  if (profile === null || profile === false) return null;
  return (
    <div className="border-t border-sidebar-border px-3 py-3">
      <div className="flex items-center gap-2.5">
        <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10 font-mono text-[11px] font-semibold uppercase text-phosphor">
          {(profile.fullName || profile.email).slice(0, 1)}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12px] text-foreground">{profile.fullName || profile.email}</div>
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                "rounded border px-1 py-px font-mono text-[9px] uppercase",
                profile.role === "admin"
                  ? "border-phosphor/40 bg-phosphor/10 text-phosphor"
                  : "border-sky-400/40 bg-sky-400/10 text-sky-400"
              )}
            >
              {profile.role === "admin" ? t.auth.roleAdmin : t.auth.roleAnalyst}
            </span>
          </div>
        </div>
        <button
          type="button"
          aria-label={t.auth.logout}
          title={t.auth.logout}
          onClick={() => void logout()}
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-sidebar-border text-muted-foreground transition-colors hover:border-rose-400/40 hover:text-rose-400"
        >
          <LogOut className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}

function EngineStatus() {
  const { t } = useI18n();
  return (
    <div className="border-t border-sidebar-border px-4 py-3">
      <div className="flex items-center gap-2 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
        <Activity className="h-3.5 w-3.5 text-phosphor" />
        <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-phosphor" />
        {t.nav.engineOnline}
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [navOpen, setNavOpen] = useState(false);
  const { t } = useI18n();
  const { profile } = useAuth();
  const currentNav =
    [...NAV_ITEMS, ...ADMIN_NAV_ITEMS].find((item) =>
      item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)
    ) ?? NAV_ITEMS[0];

  // 登录页裸渲染（无侧边栏/顶栏）
  if (pathname === "/login") {
    return <>{children}</>;
  }

  // 会话校验中/未登录（守卫正在跳转）→ 占位，避免内容闪烁
  if (profile === null || profile === false) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="flex items-center gap-2.5 font-mono text-[11px] uppercase tracking-widest text-muted-foreground">
          <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-phosphor" />
          {t.auth.checking}
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-background">
      {/* 桌面端侧边导航 */}
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-56 flex-col border-r border-sidebar-border bg-sidebar lg:flex">
        <div className="flex h-14 items-center border-b border-sidebar-border px-4">
          <Brand />
        </div>
        <NavList />
        <UserPanel />
        <EngineStatus />
      </aside>

      {/* 移动端顶部栏 */}
      <header className="fixed inset-x-0 top-0 z-40 flex h-14 items-center gap-3 border-b border-sidebar-border bg-sidebar px-4 lg:hidden">
        <button
          type="button"
          aria-label={t.nav.openMenu}
          onClick={() => setNavOpen(true)}
          className="flex h-9 w-9 items-center justify-center rounded-md border border-sidebar-border text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground"
        >
          <Menu className="h-4.5 w-4.5" />
        </button>
        <div className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10">
            <Shield className="h-4 w-4 text-phosphor" />
          </div>
          <div className="text-[13px] font-semibold tracking-wide text-foreground">
            {t.nav[currentNav.key]}
          </div>
        </div>
        <div className="ml-auto flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-phosphor" />
          Online
        </div>
      </header>

      {/* 移动端抽屉导航 */}
      <Sheet open={navOpen} onOpenChange={setNavOpen}>
        <SheetContent
          side="left"
          className="flex w-64 flex-col border-sidebar-border bg-sidebar p-0"
        >
          <SheetTitle className="sr-only">{t.nav.menu}</SheetTitle>
          <div className="flex h-14 items-center border-b border-sidebar-border px-4">
            <Brand />
          </div>
          <NavList onNavigate={() => setNavOpen(false)} />
          <UserPanel />
          <EngineStatus />
        </SheetContent>
      </Sheet>

      {/* 主内容区 */}
      <main className="min-w-0 flex-1 pt-14 lg:ml-56 lg:pt-0">
        <div className="grid-texture min-h-[calc(100vh-3.5rem)] px-4 py-4 sm:px-6 lg:min-h-screen lg:py-5">
          {children}
        </div>
      </main>
    </div>
  );
}
