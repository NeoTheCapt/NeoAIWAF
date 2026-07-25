"use client";

import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "@/components/waf/page-header";
import { useI18n } from "@/lib/i18n";
import { useAuth } from "@/lib/auth/client";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { toast } from "sonner";

interface UserItem {
  user_id: string;
  email: string;
  full_name: string | null;
  role: "admin" | "analyst";
  status: "active" | "disabled";
  last_login_at: string | null;
  created_at: string;
}

function formatTime(iso: string | null, never: string): string {
  if (!iso) return never;
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export default function UsersPage() {
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const [users, setUsers] = useState<UserItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [forbidden, setForbidden] = useState(false);
  const [disableTarget, setDisableTarget] = useState<UserItem | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/admin/users");
      const json = await res.json();
      if (res.status === 403) {
        setForbidden(true);
        return;
      }
      if (json.success) setUsers(json.data.items);
      else toast.error(t.users.loadFailed);
    } catch {
      toast.error(t.users.loadFailed);
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load]);

  const patchUser = async (user: UserItem, patch: { role?: string; status?: string }) => {
    try {
      const res = await fetch(`/api/admin/users/${user.user_id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      const json = await res.json();
      if (json.success) {
        toast.success(t.users.updateSuccess);
        void load();
      } else {
        toast.error(json.error ?? t.users.updateFailed);
      }
    } catch {
      toast.error(t.users.updateFailed);
    }
  };

  if (forbidden) {
    return (
      <div>
        <PageHeader title={t.users.title} description={t.users.subtitle} />
        <div className="rounded-md border border-rose-400/30 bg-rose-400/5 px-4 py-8 text-center font-mono text-[12px] text-rose-400">
          403 — Admin only
        </div>
      </div>
    );
  }

  return (
    <div>
      <PageHeader title={t.users.title} description={t.users.subtitle} />

      <div className="overflow-x-auto rounded-md border border-sidebar-border">
        <table className="w-full min-w-[860px] text-[12.5px]">
          <thead>
            <tr className="border-b border-sidebar-border bg-card/60 text-left">
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colEmail}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colName}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colRole}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colStatus}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colLastLogin}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colCreatedAt}</th>
              <th className="px-3 py-2.5 text-right font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.users.colActions}</th>
            </tr>
          </thead>
          <tbody>
            {loading && users.length === 0 && (
              <tr><td colSpan={7} className="px-3 py-10 text-center text-muted-foreground">…</td></tr>
            )}
            {!loading && users.length === 0 && (
              <tr><td colSpan={7} className="px-3 py-10 text-center text-muted-foreground">{t.users.empty}</td></tr>
            )}
            {users.map((u) => {
              const isSelf = profile !== null && profile !== false && u.user_id === profile.userId;
              return (
                <tr key={u.user_id} className="border-b border-sidebar-border/60 last:border-0 hover:bg-sidebar-accent/40">
                  <td className="px-3 py-2.5">
                    <span className="font-mono text-[12px] text-foreground">{u.email}</span>
                    {isSelf && <span className="ml-1.5 font-mono text-[9.5px] text-muted-foreground">(you)</span>}
                  </td>
                  <td className="px-3 py-2.5 text-muted-foreground">{u.full_name || "-"}</td>
                  <td className="px-3 py-2.5">
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-mono text-[10px] uppercase",
                        u.role === "admin"
                          ? "border-phosphor/40 bg-phosphor/10 text-phosphor"
                          : "border-sky-400/40 bg-sky-400/10 text-sky-400"
                      )}
                    >
                      {u.role === "admin" ? t.auth.roleAdmin : t.auth.roleAnalyst}
                    </Badge>
                  </td>
                  <td className="px-3 py-2.5">
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-mono text-[10px] uppercase",
                        u.status === "active"
                          ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-400"
                          : "border-rose-400/40 bg-rose-400/10 text-rose-400"
                      )}
                    >
                      {u.status === "active" ? t.users.statusActive : t.users.statusDisabled}
                    </Badge>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-muted-foreground">
                    {formatTime(u.last_login_at, t.users.never)}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-muted-foreground">
                    {formatTime(u.created_at, "-")}
                  </td>
                  <td className="px-3 py-2.5">
                    {!isSelf && (
                      <div className="flex items-center justify-end gap-2">
                        <Select
                          value={u.role}
                          onValueChange={(role) => void patchUser(u, { role })}
                        >
                          <SelectTrigger size="sm" className="h-7 w-[110px] font-mono text-[11px]">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="admin">{t.users.makeAdmin}</SelectItem>
                            <SelectItem value="analyst">{t.users.makeAnalyst}</SelectItem>
                          </SelectContent>
                        </Select>
                        {u.status === "active" ? (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 border-rose-400/40 font-mono text-[11px] text-rose-400 hover:bg-rose-400/10"
                            onClick={() => setDisableTarget(u)}
                          >
                            {t.users.disable}
                          </Button>
                        ) : (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 border-emerald-400/40 font-mono text-[11px] text-emerald-400 hover:bg-emerald-400/10"
                            onClick={() => void patchUser(u, { status: "active" })}
                          >
                            {t.users.enable}
                          </Button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <AlertDialog open={!!disableTarget} onOpenChange={(open) => !open && setDisableTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t.users.confirmDisableTitle}</AlertDialogTitle>
            <AlertDialogDescription>
              {disableTarget && fmt(t.users.confirmDisableDesc, { email: disableTarget.email })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (disableTarget) void patchUser(disableTarget, { status: "disabled" });
                setDisableTarget(null);
              }}
            >
              {t.users.disable}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
