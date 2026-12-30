"use client";

import { useCallback, useEffect, useRef, useState } from "react";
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
import {
  EMPTY_ACCESS_FORM,
  accessFormFromApp,
  accessFormToPayload,
  AccessRoutesTab,
  AccessControlTab,
  AccessHeadersTab,
  AccessLoggingTab,
  type AccessFormState,
} from "./app-access-form";

interface App {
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
  tls_cert: string | null;
  has_tls_key: boolean;
  log_config: { headers: "all" | "none" | "list"; header_list: string[]; log_body: boolean; mask_headers: string[] } | null;
  basic_auth: { enabled: boolean; realm: string; users: Array<{ username: string }> } | null;
  ip_acl: { allow: string[]; deny: string[] } | null;
  maintenance: { enabled: boolean; message: string } | null;
  header_ops: { request_set: Record<string, string>; response_set: Record<string, string>; request_remove: string[]; response_remove: string[] } | null;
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
}

const EMPTY_FORM = {
  name: "",
  slug: "",
  domain: "",
  upstream_url: "",
  description: "",
  mode: "protection" as "protection" | "detection",
  rule_set_id: "" as string,
  real_ip_header: "remote" as "remote" | "x-forwarded-for" | "x-real-ip" | "custom",
  real_ip_custom_header: "",
  ws_enabled: false,
  host_mode: "origin" as "origin" | "upstream" | "custom",
  custom_host: "",
  upstream_timeout_sec: 30,
  max_body_kb: 1024,
  tls_enabled: false,
  tls_cert: "",
  tls_key: "",
};

export default function AppsPage() {
  const [apps, setApps] = useState<App[] | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSet[]>([]);
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<App | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [accessForm, setAccessForm] = useState<AccessFormState>({ ...EMPTY_ACCESS_FORM });
  const { profile } = useAuth();
  const canEditRoutes = !!profile && profile.role === "admin";
  const [routesState, setRoutesState] = useState<"loading" | "ready" | "failed">("ready");
  const [retryRoutes, setRetryRoutes] = useState(0);
  const [routesChanged, setRoutesChanged] = useState(false);
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<App | null>(null);
  const { t, fmt } = useI18n();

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
      if (!json.success || !json.data) throw new Error(json.error ?? t.apps.loadFailed);
      setApps(json.data.items);
    } catch {
      if (!signal.aborted) setLoadFailed(true);
    }
  }, [t.apps.loadFailed]);

  useEffect(() => {
    void load();
    return () => currentLoad.current?.abort();
  }, [load]);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function loadOptions<T>(url: string, update: (value: T) => void) {
      try {
        const res = await fetch(url, { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<T>;
        if (signal.aborted) return;
        if (json.success && json.data) update(json.data);
        else toast.error(json.error ?? t.apps.loadFailed);
      } catch {
        if (!signal.aborted) toast.error(t.apps.loadFailed);
      }
    }
    void loadOptions<{ items: RuleSet[] }>("/api/rulesets", data => setRuleSets(data.items));
    void loadOptions<SystemInfo>("/api/system/info", setSysInfo);
    return () => controller.abort();
  }, [t.apps.loadFailed]);

  function openCreate() {
    setEditing(null);
    setCreatedId(null);
    setRoutesState("ready");
    setRoutesChanged(false);
    setForm(EMPTY_FORM);
    setAccessForm({ ...EMPTY_ACCESS_FORM });
    setDialogOpen(true);
  }

  function openEdit(app: App) {
    setEditing(app);
    setCreatedId(null);
    setRoutesState("loading");
    setRoutesChanged(false);
    setForm({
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
      tls_cert: app.tls_cert ?? "",
      tls_key: "",
    });
    // 访问控制配置回填（Basic Auth 用户仅回显用户名，密码留空表示不变）
    setAccessForm(accessFormFromApp(app));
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
        const json = (await res.json()) as ApiJson<{ items: AccessFormState["routes"] }>;
        if (signal.aborted) return;
        if (!res.ok || !json.success || !Array.isArray(json.data?.items)) {
          setRoutesState("failed");
          return;
        }
        const { routes } = accessFormFromApp({ routes: json.data.items });
        setAccessForm(prev => ({ ...prev, routes }));
        setRoutesState("ready");
      } catch {
        if (!signal.aborted) setRoutesState("failed");
      }
    }
    void loadRoutes(editing.id);
    return () => controller.abort();
  }, [dialogOpen, editing, canEditRoutes, retryRoutes]);

  async function save() {
    if (!form.name.trim() || !form.slug.trim() || !form.upstream_url.trim()) {
      toast.error(t.apps.requiredTip);
      return;
    }
    setSaving(true);
    let appSaved = false;
    try {
      const existingId = editing?.id ?? createdId;
      const accessBody = accessFormToPayload(accessForm);
      const payload = {
        name: form.name,
        slug: form.slug,
        domain: form.domain.trim() || null,
        upstream_url: form.upstream_url,
        description: form.description || null,
        mode: form.mode,
        rule_set_id: form.rule_set_id || null,
        real_ip_header: form.real_ip_header,
        real_ip_custom_header: form.real_ip_header === "custom" ? form.real_ip_custom_header.trim() : null,
        ws_enabled: form.ws_enabled,
        host_mode: form.host_mode,
        custom_host: form.host_mode === "custom" ? form.custom_host.trim() : null,
        upstream_timeout_sec: form.upstream_timeout_sec,
        max_body_kb: form.max_body_kb,
        tls_enabled: form.tls_enabled,
        tls_cert: form.tls_cert.trim() || undefined,
        tls_key: form.tls_key,
        ...accessBody,
      };
      const res = await fetch(existingId ? `/api/apps/${existingId}` : "/api/apps", {
        method: existingId ? "PATCH" : "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = (await res.json()) as ApiJson<{ id?: string }>;
      if (!json.success) throw new Error(json.error ?? t.apps.saveFailed);
      // 保存路由规则（全量替换语义）
      const appId = existingId ?? json.data?.id;
      if (!appId) throw new Error(t.apps.saveFailed);
      appSaved = true;
      if (!existingId) setCreatedId(appId);
      if (canEditRoutes && routesChanged && routesState === "ready") {
        const routesRes = await fetch(`/api/apps/${appId}/routes`, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ items: accessForm.routes }),
        });
        const routesJson = (await routesRes.json()) as ApiJson<unknown>;
        if (!routesRes.ok || !routesJson.success) throw new Error(routesJson.error ?? t.apps.saveFailed);
      }
      toast.success(editing ? t.apps.updated : t.apps.created);
      setDialogOpen(false);
      load();
    } catch (err) {
      if (appSaved) {
        void load();
        toast.error(t.apps.routesSaveFailed, { description: err instanceof Error ? err.message : undefined });
      } else {
        toast.error(err instanceof Error ? err.message : t.apps.saveFailed);
      }
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(app: App) {
    try {
      const res = await fetch(`/api/apps/${app.id}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ enabled: !app.enabled }),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (json.success) {
        toast.success(
          app.enabled
            ? fmt(t.apps.disabledToast, { name: app.name })
            : fmt(t.apps.enabledToast, { name: app.name })
        );
        load();
      } else {
        toast.error(json.error ?? t.apps.opFailed);
      }
    } catch {
      toast.error(t.apps.opFailed);
    }
  }

  async function remove() {
    if (!deleting) return;
    try {
      const res = await fetch(`/api/apps/${deleting.id}`, { method: "DELETE" });
      const json = (await res.json()) as ApiJson<unknown>;
      if (json.success) {
        toast.success(t.apps.deleted);
        setDeleting(null);
        load();
      } else {
        toast.error(json.error ?? t.apps.deleteFailed);
      }
    } catch {
      toast.error(t.apps.deleteFailed);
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
                  const boundSet = ruleSets.find((s) => s.id === app.rule_set_id);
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
                            checked={app.enabled}
                            onCheckedChange={() => toggleEnabled(app)}
                          />
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-foreground"
                            onClick={() => openEdit(app)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-destructive"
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
          <Tabs defaultValue="basic" className="py-1">
            <TabsList className={`grid w-full bg-raised ${canEditRoutes ? "grid-cols-5" : "grid-cols-4"}`}>
              <TabsTrigger value="basic" className="text-[12px]">{t.apps.tabBasic}</TabsTrigger>
              {canEditRoutes && <TabsTrigger value="routes" className="text-[12px]">{t.apps.tabRoutes}</TabsTrigger>}
              <TabsTrigger value="access" className="text-[12px]">{t.apps.tabAccess}</TabsTrigger>
              <TabsTrigger value="headers" className="text-[12px]">{t.apps.tabHeaders}</TabsTrigger>
              <TabsTrigger value="logging" className="text-[12px]">{t.apps.tabLog}</TabsTrigger>
            </TabsList>
            <TabsContent value="basic" className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">{t.apps.fieldName}</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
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
                  value={form.slug}
                  onChange={(e) => setForm({ ...form, slug: e.target.value })}
                  placeholder="my-app"
                  className="border-input bg-raised font-mono text-[13px]"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                {t.apps.fieldDomain}
              </Label>
              <Input
                value={form.domain}
                onChange={(e) => setForm({ ...form, domain: e.target.value })}
                placeholder={t.apps.fieldDomainPlaceholder}
                className="border-input bg-raised font-mono text-[13px]"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                {t.apps.fieldUpstream}
              </Label>
              <Input
                value={form.upstream_url}
                onChange={(e) => setForm({ ...form, upstream_url: e.target.value })}
                placeholder="http://127.0.0.1:8080"
                className="border-input bg-raised font-mono text-[13px]"
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">{t.apps.fieldMode}</Label>
                <Select
                  value={form.mode}
                  onValueChange={(v) =>
                    setForm({ ...form, mode: v as "protection" | "detection" })
                  }
                >
                  <SelectTrigger className="border-input bg-raised text-[13px]">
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
                    setForm({ ...form, rule_set_id: v === "__default__" ? "" : v })
                  }
                >
                  <SelectTrigger className="border-input bg-raised text-[13px]">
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
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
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
                      setForm({ ...form, real_ip_header: v as typeof form.real_ip_header })
                    }
                  >
                    <SelectTrigger className="border-input bg-raised text-[13px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent className="border-border bg-popover">
                      <SelectItem value="remote">{t.apps.realIpRemote}</SelectItem>
                      <SelectItem value="x-forwarded-for">X-Forwarded-For</SelectItem>
                      <SelectItem value="x-real-ip">X-Real-IP</SelectItem>
                      <SelectItem value="custom">{t.apps.realIpCustom}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.hostMode}</Label>
                  <Select
                    value={form.host_mode}
                    onValueChange={(v) =>
                      setForm({ ...form, host_mode: v as typeof form.host_mode })
                    }
                  >
                    <SelectTrigger className="border-input bg-raised text-[13px]">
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
                      value={form.real_ip_custom_header}
                      onChange={(e) => setForm({ ...form, real_ip_custom_header: e.target.value })}
                      placeholder={t.apps.realIpCustomPlaceholder}
                      className="border-input bg-raised font-mono text-[13px]"
                    />
                  </div>
                )}
                {form.host_mode === "custom" && (
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">{t.apps.hostCustom}</Label>
                    <Input
                      value={form.custom_host}
                      onChange={(e) => setForm({ ...form, custom_host: e.target.value })}
                      placeholder={t.apps.customHostPlaceholder}
                      className="border-input bg-raised font-mono text-[13px]"
                    />
                  </div>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">{t.apps.realIpHint}</p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.timeoutSec}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={600}
                    value={form.upstream_timeout_sec}
                    onChange={(e) =>
                      setForm({ ...form, upstream_timeout_sec: Number(e.target.value) || 30 })
                    }
                    className="border-input bg-raised font-mono text-[13px]"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-[12px] text-muted-foreground">{t.apps.maxBodyKb}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={10240}
                    value={form.max_body_kb}
                    onChange={(e) =>
                      setForm({ ...form, max_body_kb: Number(e.target.value) || 1024 })
                    }
                    className="border-input bg-raised font-mono text-[13px]"
                  />
                </div>
              </div>
              <p className="text-[11px] text-muted-foreground">{t.apps.maxBodyHint}</p>
              <div className="flex items-center justify-between rounded-md border border-line bg-raised px-3 py-2">
                <div className="space-y-0.5">
                  <div className="text-[13px] font-medium">{t.apps.wsEnabled}</div>
                  <div className="text-[11px] text-muted-foreground">{t.apps.wsEnabledHint}</div>
                </div>
                <Switch
                  checked={form.ws_enabled}
                  onCheckedChange={(v) => setForm({ ...form, ws_enabled: v })}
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
                  checked={form.tls_enabled}
                  onCheckedChange={(v) => setForm({ ...form, tls_enabled: v })}
                />
              </div>
              <p className="text-[11px] text-muted-foreground">{t.apps.tlsEnabledHint}</p>
              {form.tls_enabled && (
                <>
                  <div className="space-y-1.5">
                    <Label className="text-[12px] text-muted-foreground">{t.apps.tlsCert}</Label>
                    <Textarea
                      value={form.tls_cert}
                      onChange={(e) => setForm({ ...form, tls_cert: e.target.value })}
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
                      value={form.tls_key}
                      onChange={(e) => setForm({ ...form, tls_key: e.target.value })}
                      placeholder={t.apps.tlsKeyPlaceholder}
                      rows={3}
                      className="border-input bg-raised font-mono text-[11px]"
                    />
                  </div>
                </>
              )}
            </div>
            </TabsContent>
            <TabsContent value="routes" className="mt-4">
              {routesState === "ready" ? (
                <AccessRoutesTab state={accessForm} onChange={(next) => {
                  setAccessForm(next);
                  setRoutesChanged(true);
                }} t={t} />
              ) : routesState === "loading" ? <Skeleton className="h-20" /> : (
                <div role="alert" className="flex items-center gap-2">
                  {t.apps.routesLoadFailed}
                  <Button variant="outline" onClick={() => setRetryRoutes(n => n + 1)}>{t.common.retry}</Button>
                </div>
              )}
            </TabsContent>
            <TabsContent value="access" className="mt-4">
              <AccessControlTab state={accessForm} onChange={setAccessForm} t={t} />
            </TabsContent>
            <TabsContent value="headers" className="mt-4">
              <AccessHeadersTab state={accessForm} onChange={setAccessForm} t={t} />
            </TabsContent>
            <TabsContent value="logging" className="mt-4">
              <AccessLoggingTab state={accessForm} onChange={setAccessForm} t={t} />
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
      <AlertDialog open={!!deleting} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">{t.apps.deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription className="text-[13px]">
              {fmt(t.apps.deleteDescription, { name: deleting?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="border-border bg-transparent">{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              onClick={remove}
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
