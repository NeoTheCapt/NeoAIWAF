"use client";

import { useState } from "react";
import { useAdminList } from "../use-admin-list";
import { AdminPagination } from "@/components/admin-pagination";
import { formatTime } from "@/lib/format";
import { PageHeader } from "@/components/waf/page-header";
import { useI18n } from "@/lib/i18n";
import { useAuth } from "@/lib/auth/client";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Copy, Loader2, UserPlus } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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

const emptyForm = { email: "", fullName: "", role: "analyst", password: "" };

export default function UsersPage() {
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const isAdmin = !!profile && profile.role === "admin";
  const [query, setQuery] = useState("");
  const { items: users, total, page, totalPages, setPage, loading, failed, refresh, forbidden } =
    useAdminList<UserItem>("users", {}, query, isAdmin);
  const [updating, setUpdating] = useState<string | null>(null);
  const [disableTarget, setDisableTarget] = useState<UserItem | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState(emptyForm);
  const [generatedPassword, setGeneratedPassword] = useState<{ email: string; password: string } | null>(null);

  function closeCreate() {
    setCreateOpen(false);
    setForm(emptyForm);
  }

  const createUser = async () => {
    if (creating || !form.email.trim()) return;
    setCreating(true);
    try {
      const res = await fetch("/api/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: form.email.trim(),
          full_name: form.fullName.trim() || undefined,
          role: form.role,
          password: form.password || undefined,
        }),
      });
      const json = await res.json();
      if (!json.success) {
        toast.error(json.error || t.users.createFailed);
        return;
      }
      closeCreate();
      toast.success(t.users.createSuccess);
      if (json.data.generated_password) {
        setGeneratedPassword({ email: json.data.user.email, password: json.data.generated_password });
      }
      refresh();
    } catch {
      toast.error(t.users.createFailed);
    } finally {
      setCreating(false);
    }
  };

  const copyPassword = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(t.users.copied);
    } catch {
      toast.error(t.users.copyFailed);
    }
  };

  const patchUser = async (user: UserItem, patch: { role?: string; status?: string }) => {
    if (updating) return;
    setUpdating(user.user_id);
    try {
      const res = await fetch(`/api/admin/users/${user.user_id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      const json = await res.json();
      if (json.success) {
        toast.success(t.users.updateSuccess);
        refresh();
      } else {
        if (res.status === 409 || res.status === 403) refresh();
        toast.error(json.error ?? t.users.updateFailed);
      }
    } catch {
      toast.error(t.users.updateFailed);
    } finally {
      setUpdating(null);
    }
  };

  if (!isAdmin || forbidden) {
    return (
      <div>
        <PageHeader title={t.users.title} description={t.users.subtitle} />
        <div className="rounded-md border border-rose-400/30 bg-rose-400/5 px-4 py-8 text-center font-mono text-[12px] text-rose-400">
          {t.users.adminOnly}
        </div>
      </div>
    );
  }

  return (
    <div>
      <PageHeader title={t.users.title} description={t.users.subtitle}>
        <Button size="sm" onClick={() => setCreateOpen(true)}>
          <UserPlus className="mr-1.5 h-3.5 w-3.5" />
          {t.users.createUser}
        </Button>
      </PageHeader>
      <Input
        type="search"
        className="mb-3 w-full sm:max-w-sm"
        placeholder={t.users.search}
        aria-label={t.users.search}
        value={query}
        onChange={event => {
          setQuery(event.target.value);
          setPage(1);
        }}
      />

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
              <tr><td colSpan={7} className="px-3 py-10 text-center text-muted-foreground">{t.common.loading}</td></tr>
            )}
            {failed && (
              <tr><td colSpan={7} className="py-8 text-center">
                {t.users.loadFailed}
                <Button size="sm" variant="outline" className="ml-3" onClick={refresh}>{t.common.retry}</Button>
              </td></tr>
            )}
            {!failed && !loading && users.length === 0 && (
              <tr><td colSpan={7} className="px-3 py-10 text-center text-muted-foreground">{t.users.empty}</td></tr>
            )}
            {users.map((u) => {
              const isSelf = u.user_id === profile.userId;
              return (
                <tr key={u.user_id} className="border-b border-sidebar-border/60 last:border-0 hover:bg-sidebar-accent/40">
                  <td className="px-3 py-2.5">
                    <span className="font-mono text-[12px] text-foreground">{u.email}</span>
                    {isSelf && <span className="ml-1.5 font-mono text-[9.5px] text-muted-foreground">{t.users.self}</span>}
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
                    {u.last_login_at ? formatTime(u.last_login_at) : t.users.never}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-muted-foreground">
                    {formatTime(u.created_at)}
                  </td>
                  <td className="px-3 py-2.5">
                    {!isSelf && (
                      <div className="flex items-center justify-end gap-2">
                        <Select
                          disabled={updating !== null}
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
                            disabled={updating !== null}
                            onClick={() => setDisableTarget(u)}
                          >
                            {t.users.disable}
                          </Button>
                        ) : (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 border-emerald-400/40 font-mono text-[11px] text-emerald-400 hover:bg-emerald-400/10"
                            disabled={updating !== null}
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

      <AdminPagination {...{ total, page, totalPages, loading, setPage }} />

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

      {/* 新建用户 */}
      <Dialog open={createOpen} onOpenChange={(open) => { if (!open && !creating) closeCreate(); }}>
        <DialogContent className="w-full sm:max-w-[440px]">
          <DialogHeader>
            <DialogTitle>{t.users.createTitle}</DialogTitle>
            <DialogDescription>{t.users.createDesc}</DialogDescription>
          </DialogHeader>
          <form id="create-user" className="grid gap-3 py-1" onSubmit={event => { event.preventDefault(); void createUser(); }}>
            <div className="grid gap-1.5">
              <Label htmlFor="new-user-email" className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                {t.users.emailLabel} *
              </Label>
              <Input
                id="new-user-email"
                required
                maxLength={255}
                type="email"
                value={form.email}
                onChange={(e) => setForm((f) => ({ ...f, email: e.target.value }))}
                placeholder={t.auth.emailPlaceholder}
                className="h-9 bg-background font-mono text-[12.5px]"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="new-user-name" className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                {t.users.nameLabel}
              </Label>
              <Input
                id="new-user-name"
                maxLength={128}
                value={form.fullName}
                onChange={(e) => setForm((f) => ({ ...f, fullName: e.target.value }))}
                placeholder={t.auth.fullNamePlaceholder}
                className="h-9 bg-background text-[13px]"
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor="new-user-role" className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  {t.users.roleLabel}
                </Label>
                <Select
                  value={form.role}
                  onValueChange={(v) => setForm((f) => ({ ...f, role: v as "admin" | "analyst" }))}
                >
                  <SelectTrigger id="new-user-role" className="h-9 text-[12.5px]"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="analyst" className="text-[12.5px]">{t.auth.roleAnalyst}</SelectItem>
                    <SelectItem value="admin" className="text-[12.5px]">{t.auth.roleAdmin}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="new-user-password" className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  {t.users.passwordLabel}
                </Label>
                <Input
                  id="new-user-password"
                  type="password"
                  minLength={6}
                  autoComplete="new-password"
                  value={form.password}
                  onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                  placeholder={t.users.passwordAutoHint}
                  className="h-9 bg-background font-mono text-[12px]"
                />
              </div>
            </div>
          </form>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={closeCreate} disabled={creating}>
              {t.common.cancel}
            </Button>
            <Button size="sm" form="create-user" type="submit" disabled={creating || !form.email.trim()}>
              {creating ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : null}
              {t.users.create}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 一次性初始密码展示 */}
      <AlertDialog open={generatedPassword !== null} onOpenChange={(open) => !open && setGeneratedPassword(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t.users.initialPasswordTitle}</AlertDialogTitle>
            <AlertDialogDescription>{t.users.initialPasswordDesc}</AlertDialogDescription>
          </AlertDialogHeader>
          {generatedPassword && (
            <div className="flex items-center gap-2 rounded-md border border-phosphor/30 bg-phosphor/5 px-3 py-2.5">
              <code className="flex-1 break-all font-mono text-[13px] text-phosphor">{generatedPassword.password}</code>
              <Button
                size="sm"
                variant="outline"
                className="h-8 shrink-0"
                onClick={() => void copyPassword(generatedPassword.password)}
              >
                <Copy className="mr-1.5 h-3.5 w-3.5" />
                {t.users.copy}
              </Button>
            </div>
          )}
          {generatedPassword && (
            <p className="font-mono text-[11.5px] text-muted-foreground">{generatedPassword.email}</p>
          )}
          <AlertDialogFooter>
            <AlertDialogAction onClick={() => setGeneratedPassword(null)}>{t.common.close}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
