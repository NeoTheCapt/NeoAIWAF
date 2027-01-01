"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { ExternalLink, Globe, Pencil, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { PageHeader } from "@/components/waf/page-header";
import { StatusDot } from "@/components/waf/badges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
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
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatTime } from "@/lib/format";
import { useAuth } from "@/lib/auth/client";
import { useI18n } from "@/lib/i18n";
import type { RouteUpdate } from "@/lib/waf/route-input";
import { isAppIssue, type AppIssue } from "@/lib/waf/app-issues";
import { useAppFeedback } from "./app-feedback";
import { EMPTY_FORM, locateAppIssue, prepareAppSave, savedAppSnapshot, type AppSnapshot } from "./app-save";
import {
  EMPTY_ACCESS_FORM,
  accessFormFromApp,
  AccessRoutesTab,
  AccessControlTab,
  AccessHeadersTab,
  AccessLoggingTab,
  type AccessFormState,
  type AppAccess,
} from "./app-access-form";

interface App extends AppAccess {
  id: string;
  name: string;
  slug: string;
  domain: string | null;
  upstream_url: string;
  description: string | null;
  enabled: boolean;
  mode: "protection" | "detection";
  rule_set_id: string | null;
  created_at: string;
  real_ip_header: "remote" | "x-forwarded-for" | "x-real-ip" | "custom";
  real_ip_custom_header: string | null;
  ws_enabled: boolean;
  host_mode: "origin" | "upstream" | "custom";
  custom_host: string | null;
  upstream_timeout_sec: number;
  max_body_kb: number;
  tls_enabled: boolean;
  has_tls_cert: boolean;
  has_tls_key: boolean;
}

interface RuleSet {
  id: string;
  name: string;
  version: string;
  status: string;
  is_default: boolean;
}

interface SystemInfo {
  admin_console: { port: number; url: string; role: string };
  gateway: { port: number; url: string; role: string };
  demo_upstream: { port: number; role: string };
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
  issue?: unknown;
}

export default function AppsPage() {
  const [apps, setApps] = useState<App[] | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSet[]>([]);
  const rulesById = useMemo(() => new Map(ruleSets.map(set => [set.id, set])), [ruleSets]);
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<App | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [accessForm, setAccessForm] = useState<AccessFormState>({ ...EMPTY_ACCESS_FORM });
  const { profile } = useAuth();
  const canEditRoutes = !!profile && profile.role === "admin";
  const [routesState, setRoutesState] = useState<"loading" | "ready" | "failed">("ready");
  const [retryRoutes, setRetryRoutes] = useState(0);
  const [saved, setSaved] = useState<AppSnapshot | null>(null);
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<App | null>(null);
  const [removing, setRemoving] = useState(false);
  const [switching, setSwitching] = useState<ReadonlySet<string>>(() => new Set());
  const { t, fmt } = useI18n();
  const { tab, setTab, banner, field, showIssue, reset, clearIssue } = useAppFeedback();

  const [loadFailed, setLoadFailed] = useState(false);
  const currentLoad = useRef<AbortController | null>(null);
  const load = useCallback(async () => {
    currentLoad.current?.abort();
    const controller = new AbortController();
    currentLoad.current = controller;
    const { signal } = controller;
    setLoadFailed(false);
    try {
      const res = await fetch("/api/apps", { cache: "no-store", signal });
      const json = (await res.json()) as ApiJson<{ items: App[] }>;
      if (signal.aborted) return;
      if (!res.ok || !json.success || !Array.isArray(json.data?.items)) throw new Error(json.error ?? t.apps.loadFailed);
      setApps(json.data.items);
    } catch {
      if (!signal.aborted) setLoadFailed(true);
    } finally {
      if (currentLoad.current === controller) currentLoad.current = null;
    }
  }, [t.apps.loadFailed]);

  useEffect(() => {
    void load();
    return () => currentLoad.current?.abort();
  }, [load]);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function loadOptions<T>(url: string, failure: string, update: (value: T) => void) {
      try {
        const res = await fetch(url, { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<T>;
        if (signal.aborted) return;
        if (res.ok && json.success && json.data) update(json.data);
        else toast.error(failure);
      } catch {
        if (!signal.aborted) toast.error(failure);
      }
    }
    void loadOptions<{ items: RuleSet[] }>("/api/rulesets", t.apps.rulesetLoadFailed, data => {
      if (!Array.isArray(data.items)) throw new Error(t.apps.rulesetLoadFailed);
      setRuleSets(data.items);
    });
    void loadOptions<SystemInfo>("/api/system/info", t.apps.systemLoadFailed, setSysInfo);
    return () => controller.abort();
  }, [t.apps.rulesetLoadFailed, t.apps.systemLoadFailed]);

  function openCreate() {
    reset();
    setEditing(null);
    setCreatedId(null);
    setRoutesState("ready");
    setSaved(null);
    setForm(EMPTY_FORM);
    setAccessForm({ ...EMPTY_ACCESS_FORM });
    setDialogOpen(true);
  }

  function openEdit(app: App) {
    reset();
    setEditing(app);
    setCreatedId(null);
    setRoutesState("loading");
    const initial = {
      name: app.name,
      slug: app.slug,
      domain: app.domain ?? "",
      upstream_url: app.upstream_url,
      description: app.description ?? "",
      mode: app.mode,
      rule_set_id: app.rule_set_id ?? "",
      real_ip_header: app.real_ip_header ?? "remote",
      real_ip_custom_header: app.real_ip_custom_header ?? "",
      ws_enabled: app.ws_enabled ?? false,
      host_mode: app.host_mode ?? "origin",
      custom_host: app.custom_host ?? "",
      upstream_timeout_sec: app.upstream_timeout_sec ?? 30,
      max_body_kb: app.max_body_kb ?? 1024,
      tls_enabled: app.tls_enabled ?? false,
      tls_cert: "",
      tls_key: "",
    };
    const access = accessFormFromApp(app);
    setSaved({ form: initial, access });
    setForm(initial);
    setAccessForm(access);
    setDialogOpen(true);
  }

  useEffect(() => {
    if (!dialogOpen || !editing || !canEditRoutes) return;
    const controller = new AbortController();
    const { signal } = controller;
    async function loadRoutes(id: string) {
      setRoutesState("loading");
      try {
        const res = await fetch(`/api/apps/${id}/routes`, { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<RouteUpdate & { version?: string }>;
        if (signal.aborted) return;
        if (!res.ok || !json.success || !Array.isArray(json.data?.items)) {
          setRoutesState("failed");
          return;
        }
        const { routes } = accessFormFromApp({ routes: json.data.items });
        const routeVersion = json.data.version;
        setSaved(prev => prev && ({ ...prev, routeVersion, access: { ...prev.access, routes } }));
        setAccessForm(prev => ({ ...prev, routes }));
        setRoutesState("ready");
      } catch {
        if (!signal.aborted) setRoutesState("failed");
      }
    }
    void loadRoutes(editing.id);
    return () => controller.abort();
  }, [dialogOpen, editing, canEditRoutes, retryRoutes]);

  function updateForm(patch: Partial<AppSnapshot["form"]>) {
    clearIssue();
    setForm(prev => ({ ...prev, ...patch }));
  }

  function updateAccess(next: AccessFormState) {
    clearIssue();
    setAccessForm(next);
  }

  async function save() {
    if (saving) return;
    clearIssue();
    setSaving(true);
    let appSaved = false;
    let savingRoutes = false;
    let problem: AppIssue | null = null;
    try {
      const current = { form, access: accessForm };
      const update = prepareAppSave(current, saved, canEditRoutes && routesState === "ready");
      if (update.error) {
        showIssue(update);
        return;
      }

      let appId = editing?.id ?? createdId;
      if (!appId || Object.keys(update.payload).length) {
        const res = await fetch(appId ? `/api/apps/${appId}` : "/api/apps", {
          method: appId ? "PATCH" : "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(update.payload),
        });
        const json = (await res.json()) as ApiJson<{ id?: string }>;
        if (!res.ok || !json.success) {
          if (isAppIssue(json.issue)) problem = locateAppIssue(json.issue, accessForm);
          throw new Error(json.error ?? t.apps.saveFailed);
        }
        if (!appId) {
          if (!json.data?.id) throw new Error(t.apps.saveFailed);
          appId = json.data.id;
          setCreatedId(appId);
        }
        appSaved = true;
      }

      if (update.routeUpdate) {
        savingRoutes = true;
        const routesRes = await fetch(`/api/apps/${appId}/routes`, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(update.routeUpdate),
        });
        const routesJson = (await routesRes.json()) as ApiJson<unknown>;
        if (!routesRes.ok || !routesJson.success) {
          if (isAppIssue(routesJson.issue)) problem = routesJson.issue;
          throw new Error(routesJson.error ?? t.apps.routesOnlyFailed);
        }
      }
      toast.success(editing ? t.apps.updated : t.apps.created);
      setDialogOpen(false);
      load();
    } catch (err) {
      if (problem) showIssue(problem);
      else if (savingRoutes) setTab("tabRoutes");
      if (appSaved) {
        const snapshot = savedAppSnapshot({ form, access: accessForm }, saved);
        setSaved(snapshot);
        setForm(snapshot.form);
        setAccessForm({ ...snapshot.access, routes: accessForm.routes });
        void load();
        toast.error(problem ? t.apps.routesNeedReview : t.apps.routesSaveFailed);
      } else if (!problem) {
        toast.error(savingRoutes ? t.apps.routesOnlyFailed : err instanceof Error ? err.message : t.apps.saveFailed);
      }
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(app: App) {
    if (switching.has(app.id)) return;
    setSwitching(ids => new Set(ids).add(app.id));
    try {
      const res = await fetch(`/api/apps/${app.id}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ enabled: !app.enabled }),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (res.ok && json.success) {
        toast.success(
          app.enabled
            ? fmt(t.apps.disabledToast, { name: app.name })
            : fmt(t.apps.enabledToast, { name: app.name })
        );
        // 开关只改变当前行，无需重新拉取全部站点及规则集。
        setApps(rows => rows?.map(row => row.id === app.id ? { ...row, enabled: !app.enabled } : row) ?? null);
        // 较早发起的列表查询可能仍会返回旧状态。
        if (currentLoad.current) void load();
      } else {
        toast.error(json.error ?? t.apps.opFailed);
      }
    } catch {
      toast.error(t.apps.opFailed);
    } finally {
      setSwitching(ids => {
        const next = new Set(ids);
        next.delete(app.id);
        return next;
      });
    }
  }

  async function remove() {
    if (!deleting || removing) return;
    setRemoving(true);
    try {
      const res = await fetch(`/api/apps/${deleting.id}`, { method: "DELETE" });
      const json = (await res.json()) as ApiJson<unknown>;
      if (res.ok && json.success) {
        toast.success(t.apps.deleted);
        setDeleting(null);
        setApps(rows => rows?.filter(row => row.id !== deleting.id) ?? null);
        if (currentLoad.current) void load();
      } else {
        toast.error(json.error ?? t.apps.deleteFailed);
      }
    } catch {
      toast.error(t.apps.deleteFailed);
    } finally {
      setRemoving(false);
    }
  }

  return (
    <div>
      <PageHeader
        title={t.apps.title}
        description={t.apps.description}
      >
        <Button
          onClick={openCreate}
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
          size="sm"
        >
          <Plus className="mr-1 h-3.5 w-3.5" />
          {t.apps.create}
        </Button>
      </PageHeader>

      {/* 拓扑提示 */}
      {sysInfo && (
        <Card className="mb-4 border-border bg-card">
          <CardContent className="flex flex-wrap items-center gap-x-6 gap-y-2 px-5 py-3 text-[12px]">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <ShieldCheck className="h-3.5 w-3.5 text-phosphor" />
              {t.apps.trafficPath} <span className="font-mono text-phosphor">{t.apps.gateway}</span>
              {t.apps.standaloneEntry}
              <a
                href={sysInfo.gateway.url}
                target="_blank"
                rel="noreferrer"
                className="ml-1 font-mono text-phosphor hover:underline"
              >
                {sysInfo.gateway.url.replace(/^https?:\/\//, "")}
              </a>
              {t.apps.toDownstream}
            </span>
            <span className="text-muted-foreground/70">
              {t.apps.productionTip}
            </span>
          </CardContent>
        </Card>
      )}

      <Card className="border-border bg-card">
        <CardContent className="px-0 py-0">
          {loadFailed ? (
            <div className="flex items-center justify-center gap-3 p-6">
              {t.apps.loadFailed}
              <Button variant="outline" onClick={load}>{t.common.retry}</Button>
            </div>
          ) : !apps ? (
            <div className="p-6">
              <Skeleton className="h-40 w-full bg-muted/40" />
            </div>
          ) : apps.length === 0 ? (
            <div className="flex h-40 items-center justify-center text-[13px] text-muted-foreground">
              {t.apps.empty}
            </div>
          ) : (
            <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left">
              <thead>
                <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  <th className="px-5 py-2.5 font-medium">{t.apps.colApp}</th>
                  <th className="py-2.5 font-medium">{t.apps.colAccessUrl}</th>
                  <th className="py-2.5 font-medium">{t.apps.colUpstream}</th>
                  <th className="py-2.5 font-medium">{t.apps.colMode}</th>
                  <th className="py-2.5 font-medium">{t.apps.colRuleset}</th>
                  <th className="py-2.5 font-medium">{t.common.status}</th>
                  <th className="py-2.5 pr-5 text-right font-medium">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {apps.map((app) => {
                  const boundSet = app.rule_set_id ? rulesById.get(app.rule_set_id) : undefined;
                  const busy = switching.has(app.id);
                  const previewUrl = sysInfo ? `${sysInfo.gateway.url}/${app.slug}/` : null;
                  return (
                    <tr key={app.id} className="row-glow border-b border-border/60 text-[13px]">
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2.5">
                          <div className="flex h-8 w-8 items-center justify-center rounded border border-border bg-raised">
                            <Globe className="h-3.5 w-3.5 text-muted-foreground" />
                          </div>
                          <div>
                            <div className="font-medium text-foreground">{app.name}</div>
                            <div className="font-mono text-[10.5px] text-muted-foreground">
                              {t.apps.joinedAt} {formatTime(app.created_at)}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="py-3">
                        <div className="space-y-1">
                          {app.domain && (
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-[12px] text-foreground">
                                https://{app.domain}
                              </span>
                              <Badge
                                variant="outline"
                                className="border-phosphor/30 bg-phosphor/10 font-mono text-[9px] uppercase text-phosphor"
                              >
                                {t.apps.businessDomain}
                              </Badge>
                            </div>
                          )}
                          {previewUrl && (
                            <a
                              href={previewUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground hover:text-phosphor hover:underline"
                            >
                              {previewUrl.replace(/^https?:\/\//, "")}
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                        </div>
                      </td>
                      <td className="max-w-[200px] truncate py-3 font-mono text-[12px] text-muted-foreground">
                        {app.upstream_url}
                      </td>
                      <td className="py-3">
                        <Badge
                          variant="outline"
                          className={
                            app.mode === "protection"
                              ? "border-[#fb4d6d]/40 bg-[#fb4d6d]/10 font-mono text-[10px] uppercase text-[#fb4d6d]"
                              : "border-[#fbbf24]/40 bg-[#fbbf24]/10 font-mono text-[10px] uppercase text-[#fbbf24]"
                          }
                        >
                          {app.mode === "protection" ? t.apps.modeProtection : t.apps.modeDetection}
                        </Badge>
                      </td>
                      <td className="py-3 text-[12px] text-muted-foreground">
                        {boundSet ? `${boundSet.name} v${boundSet.version}` : t.apps.defaultRuleset}
                      </td>
                      <td className="py-3">
                        <StatusDot on={app.enabled} label={app.enabled ? t.common.protecting : t.common.disabledState} />
                      </td>
                      <td className="py-3 pr-5">
                        <div className="flex items-center justify-end gap-1.5">
                          <Switch
                            aria-label={fmt(t.apps.switchApp, { name: app.name })}
                            aria-busy={busy}
                            disabled={busy}
                            checked={app.enabled}
                            onCheckedChange={() => toggleEnabled(app)}
                          />
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-foreground"
                            aria-label={fmt(t.apps.dialogEdit, { name: app.name })}
                            disabled={busy}
                            onClick={() => openEdit(app)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-destructive"
                            aria-label={fmt(t.apps.deleteApp, { name: app.name })}
                            disabled={busy}
                            onClick={() => setDeleting(app)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 创建/编辑弹窗 */}
      <Dialog open={dialogOpen} onOpenChange={(open) => { if (!saving) setDialogOpen(open); }}>
        <DialogContent className="max-h-[92vh] overflow-y-auto border-border bg-card sm:max-w-[680px]">
          <DialogHeader>
            <DialogTitle className="text-[15px]">
              {editing ? fmt(t.apps.dialogEdit, { name: editing.name }) : t.apps.dialogCreate}
            </DialogTitle>
          </DialogHeader>
          <Tabs value={tab} onValueChange={setTab} inert={saving} aria-busy={saving} className="min-w-0 py-1">
            <TabsList className="flex h-auto w-full flex-wrap gap-1 bg-raised [&>button]:h-8 [&>button]:basis-auto">
              <TabsTrigger value="tabBasic" className="text-[12px]">{t.apps.tabBasic}</TabsTrigger>
              {canEditRoutes && <TabsTrigger value="tabRoutes" className="text-[12px]">{t.apps.tabRoutes}</TabsTrigger>}
              <TabsTrigger value="tabAccess" className="text-[12px]">{t.apps.tabAccess}</TabsTrigger>
              <TabsTrigger value="tabHeaders" className="text-[12px]">{t.apps.tabHeaders}</TabsTrigger>
              <TabsTrigger value="tabLog" className="text-[12px]">{t.apps.tabLog}</TabsTrigger>
            </TabsList>
            {banner}
            <TabsContent value="tabBasic" className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">{t.apps.fieldName}</Label>
                <Input
                  {...field("fieldName")}
                  value={form.name}
                  onChange={(e) => updateForm({ name: e.target.value })}
                  placeholder={t.apps.fieldNamePlaceholder}
                  className="border-input bg-raised text-[13px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">
                  {t.apps.fieldSlug}
                </Label>
                <Input
                  disabled={!!editing || !!createdId}
                  {...field("fieldSlug")}
                  value={form.slug}
                  onChange={(e) => updateForm({ slug: e.target.value })}
                  placeholder="my-app"
                  className="border-input bg-raised font-mono text-[13px]"
                />
                <p className="text-[11px] text-muted-foreground">{t.apps.slugHint}</p>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                {t.apps.fieldDomain}
              </Label>
              <Input
                {...field("fieldDomain")}
                value={form.domain}
                onChange={(e) => updateForm({ domain: e.target.value })}
                placeholder={t.apps.fieldDomainPlaceholder}
                className="border-input bg-raised font-mono text-[13px]"
              />
              <p className="text-[11px] text-muted-foreground">{t.apps.domainHint}</p>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                {t.apps.fieldUpstream}
              </Label>
              <Input
                {...field("fieldUpstream")}
                value={form.upstream_url}
                onChange={(e) => updateForm({ upstream_url: e.target.value })}
                placeholder="http://127.0.0.1:8080"
                className="border-input bg-raised font-mono text-[13px]"
              />
              <p className="text-[11px] text-muted-foreground">{t.apps.upstreamHint}</p>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">{t.apps.fieldMode}</Label>
                <Select
                  value={form.mode}
                  onValueChange={(v) =>
                    updateForm({ mode: v as "protection" | "detection" })
                  }
                >
                  <SelectTrigger {...field("fieldMode")} className="border-input bg-raised text-[13px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="border-border bg-popover">
                    <SelectItem value="protection">{t.apps.modeProtectionFull}</SelectItem>
                    <SelectItem value="detection">{t.apps.modeDetectionFull}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">{t.apps.fieldRuleset}</Label>
                <Select
                  value={form.rule_set_id || "__default__"}
                  onValueChange={(v) =>
                    updateForm({ rule_set_id: v === "__default__" ? "" : v })
                  }
                >
                  <SelectTrigger {...field("fieldRuleset")} className="border-input bg-raised text-[13px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="border-border bg-popover">
                    <SelectItem value="__default__">{t.apps.defaultRuleset}</SelectItem>
                    {ruleSets.map((s) => (
                      <SelectItem key={s.id} value={s.id}>
                        {s.name} v{s.version}
                        {s.status !== "active" ? t.apps.inactiveSuffix : ""}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">{t.apps.fieldDescription}</Label>
              <Textarea
                {...field("fieldDescription")}
                value={form.description}
                onChange={(e) => updateForm({ description: e.target.value })}
                placeholder={t.apps.fieldDescriptionPlaceholder}
                rows={2}
                className="border-input bg-raised text-[13px]"
              />
            </div>
            {form.slug && sysInfo && (
              <div className="space-y-1 rounded-md border border-phosphor/20 bg-phosphor/5 px-3 py-2 font-mono text-[11.5px] text-phosphor">
                <div>{t.apps.previewAccess} {sysInfo.gateway.url}/{form.slug}/…</div>
                {form.domain && <div>{t.apps.productionAccess} https://{form.domain}/</div>}
              </div>
            )}

            {/* 网关配置 */}
            <div className="space-y-3 rounded-md border border-line p-3">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                {t.apps.sectionGateway}
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.realIpHeader}</Label>
                  <Select
                    value={form.real_ip_header}
                    onValueChange={(v) =>
                      updateForm({ real_ip_header: v as typeof form.real_ip_header })
                    }
                  >
                    <SelectTrigger {...field("realIpHeader")} className="border-input bg-raised text-[13px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent className="border-border bg-popover">
                      <SelectItem value="remote">{t.apps.realIpRemote}</SelectItem>
                      <SelectItem value="x-forwarded-for">X-Forwarded-For</SelectItem>
                      <SelectItem value="x-real-ip">X-Real-IP</SelectItem>
                      <SelectItem value="custom">{t.apps.realIpCustom}</SelectItem>
                    </SelectContent>
                  </Select>
                  <p className="text-[11px] text-muted-foreground">{t.apps.realIpHint}</p>
                </div>
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.hostMode}</Label>
                  <Select
                    value={form.host_mode}
                    onValueChange={(v) =>
                      updateForm({ host_mode: v as typeof form.host_mode })
                    }
                  >
                    <SelectTrigger {...field("hostMode")} className="border-input bg-raised text-[13px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent className="border-border bg-popover">
                      <SelectItem value="origin">{t.apps.hostOrigin}</SelectItem>
                      <SelectItem value="upstream">{t.apps.hostUpstream}</SelectItem>
                      <SelectItem value="custom">{t.apps.hostCustom}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {form.real_ip_header === "custom" && (
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">{t.apps.realIpCustomHeader}</Label>
                    <Input
                      {...field("realIpCustomHeader")}
                      value={form.real_ip_custom_header}
                      onChange={(e) => updateForm({ real_ip_custom_header: e.target.value })}
                      placeholder={t.apps.realIpCustomPlaceholder}
                      className="border-input bg-raised font-mono text-[13px]"
                    />
                  </div>
                )}
                {form.host_mode === "custom" && (
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">{t.apps.hostCustom}</Label>
                    <Input
                      {...field("hostCustom")}
                      value={form.custom_host}
                      onChange={(e) => updateForm({ custom_host: e.target.value })}
                      placeholder={t.apps.customHostPlaceholder}
                      className="border-input bg-raised font-mono text-[13px]"
                    />
                  </div>
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.timeoutSec}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={600}
                    {...field("timeoutSec")}
                    value={form.upstream_timeout_sec}
                    onChange={(e) =>
                      updateForm({ upstream_timeout_sec: e.target.value ? Number(e.target.value) : 30 })
                    }
                    className="border-input bg-raised font-mono text-[13px]"
                  />
                  <p className="text-[11px] text-muted-foreground">{t.apps.timeoutHint}</p>
                </div>
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.maxBodyKb}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={10240}
                    {...field("maxBodyKb")}
                    value={form.max_body_kb}
                    onChange={(e) =>
                      updateForm({ max_body_kb: e.target.value ? Number(e.target.value) : 1024 })
                    }
                    className="border-input bg-raised font-mono text-[13px]"
                  />
                  <p className="text-[11px] text-muted-foreground">{t.apps.maxBodyHint}</p>
                </div>
              </div>
              <div className="flex items-center justify-between rounded-md border border-line bg-raised px-3 py-2">
                <div className="space-y-0.5">
                  <div className="text-[13px] font-medium">{t.apps.wsEnabled}</div>
                  <div className="text-[11px] text-muted-foreground">{t.apps.wsEnabledHint}</div>
                </div>
                <Switch
                  {...field("wsEnabled")}
                  checked={form.ws_enabled}
                  onCheckedChange={(v) => updateForm({ ws_enabled: v })}
                />
              </div>
            </div>

            {/* HTTPS 证书 */}
            <div className="space-y-3 rounded-md border border-line p-3">
              <div className="flex items-center justify-between">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  {t.apps.sectionTls}
                </div>
                <Switch
                  {...field("sectionTls")}
                  checked={form.tls_enabled}
                  onCheckedChange={(v) => updateForm({ tls_enabled: v })}
                />
              </div>
              <p className="text-[11px] text-muted-foreground">{t.apps.tlsEnabledHint}</p>
              {form.tls_enabled && (
                <>
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">
                      {t.apps.tlsCert}
                      {editing?.has_tls_cert && (
                        <span className="ml-1 text-phosphor">{t.apps.tlsKeepHint}</span>
                      )}
                    </Label>
                    <Textarea
                      {...field("tlsCert")}
                      value={form.tls_cert}
                      onChange={(e) => updateForm({ tls_cert: e.target.value })}
                      placeholder={t.apps.tlsCertPlaceholder}
                      rows={3}
                      className="border-input bg-raised font-mono text-[11px]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">
                      {t.apps.tlsKey}
                      {editing?.has_tls_key && (
                        <span className="ml-1 text-phosphor">{t.apps.tlsKeepHint}</span>
                      )}
                    </Label>
                    <Textarea
                      {...field("tlsKey")}
                      value={form.tls_key}
                      onChange={(e) => updateForm({ tls_key: e.target.value })}
                      placeholder={t.apps.tlsKeyPlaceholder}
                      rows={3}
                      className="border-input bg-raised font-mono text-[11px]"
                    />
                  </div>
                </>
              )}
            </div>
            </TabsContent>
            <TabsContent value="tabRoutes" className="mt-4">
              {routesState === "ready" ? (
                <AccessRoutesTab state={accessForm} onChange={updateAccess} field={field} t={t} />
              ) : routesState === "loading" ? <Skeleton className="h-20" /> : (
                <div role="alert" className="flex items-center gap-2">
                  {t.apps.routesLoadFailed}
                  <Button variant="outline" onClick={() => setRetryRoutes(n => n + 1)}>{t.common.retry}</Button>
                </div>
              )}
            </TabsContent>
            <TabsContent value="tabAccess" className="mt-4">
              <AccessControlTab state={accessForm} saved={saved?.access} onChange={updateAccess} field={field} t={t} />
            </TabsContent>
            <TabsContent value="tabHeaders" className="mt-4">
              <AccessHeadersTab state={accessForm} onChange={updateAccess} field={field} t={t} />
            </TabsContent>
            <TabsContent value="tabLog" className="mt-4">
              <AccessLoggingTab state={accessForm} onChange={updateAccess} field={field} t={t} />
            </TabsContent>
          </Tabs>
          <DialogFooter>
            <Button variant="ghost" size="sm" disabled={saving} onClick={() => setDialogOpen(false)}>
              {t.common.cancel}
            </Button>
            <Button
              size="sm"
              onClick={save}
              disabled={saving}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              {saving ? t.common.saving : editing ? t.common.saveChanges : t.common.confirmCreate}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认 */}
      <AlertDialog open={!!deleting} onOpenChange={(open) => { if (!open && !removing) setDeleting(null); }}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">{t.apps.deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription className="text-[13px]">
              {fmt(t.apps.deleteDescription, { name: deleting?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing} className="border-border bg-transparent">{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              aria-busy={removing}
              onClick={(event) => { event.preventDefault(); void remove(); }}
              className="bg-destructive text-white hover:bg-destructive/85"
            >
              {t.common.confirmDelete}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
