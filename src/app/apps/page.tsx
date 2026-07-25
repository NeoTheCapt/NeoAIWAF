"use client";

import { useCallback, useEffect, useState } from "react";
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
import { formatTime } from "@/lib/format";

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
};

export default function AppsPage() {
  const [apps, setApps] = useState<App[] | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSet[]>([]);
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<App | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<App | null>(null);

  const load = useCallback(async () => {
    const [appsRes, setsRes, infoRes] = await Promise.all([
      fetch("/api/apps", { cache: "no-store" }),
      fetch("/api/rulesets", { cache: "no-store" }),
      fetch("/api/system/info", { cache: "no-store" }),
    ]);
    const appsJson = (await appsRes.json()) as ApiJson<{ items: App[] }>;
    const setsJson = (await setsRes.json()) as ApiJson<{ items: RuleSet[] }>;
    const infoJson = (await infoRes.json()) as ApiJson<SystemInfo>;
    if (appsJson.success && appsJson.data) setApps(appsJson.data.items);
    else toast.error(appsJson.error ?? "加载应用失败");
    if (setsJson.success && setsJson.data) setRuleSets(setsJson.data.items);
    if (infoJson.success && infoJson.data) setSysInfo(infoJson.data);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  function openCreate() {
    setEditing(null);
    setForm(EMPTY_FORM);
    setDialogOpen(true);
  }

  function openEdit(app: App) {
    setEditing(app);
    setForm({
      name: app.name,
      slug: app.slug,
      domain: app.domain ?? "",
      upstream_url: app.upstream_url,
      description: app.description ?? "",
      mode: app.mode,
      rule_set_id: app.rule_set_id ?? "",
    });
    setDialogOpen(true);
  }

  async function save() {
    if (!form.name.trim() || !form.slug.trim() || !form.upstream_url.trim()) {
      toast.error("名称、接入标识、上游地址均为必填");
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: form.name,
        slug: form.slug,
        domain: form.domain.trim() || null,
        upstream_url: form.upstream_url,
        description: form.description || null,
        mode: form.mode,
        rule_set_id: form.rule_set_id || null,
      };
      const res = await fetch(editing ? `/api/apps/${editing.id}` : "/api/apps", {
        method: editing ? "PATCH" : "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (!json.success) throw new Error(json.error ?? "保存失败");
      toast.success(editing ? "应用已更新" : "应用已接入");
      setDialogOpen(false);
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(app: App) {
    const res = await fetch(`/api/apps/${app.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: !app.enabled }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success(app.enabled ? `已停用「${app.name}」` : `已启用「${app.name}」`);
      load();
    } else {
      toast.error(json.error ?? "操作失败");
    }
  }

  async function remove() {
    if (!deleting) return;
    const res = await fetch(`/api/apps/${deleting.id}`, { method: "DELETE" });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success("应用已删除");
      setDeleting(null);
      load();
    } else {
      toast.error(json.error ?? "删除失败");
    }
  }

  return (
    <div>
      <PageHeader
        title="应用接入"
        description="业务站点以独立域名接入 WAF 网关，流量经引擎检测后反代至下游上游"
      >
        <Button
          onClick={openCreate}
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
          size="sm"
        >
          <Plus className="mr-1 h-3.5 w-3.5" />
          接入应用
        </Button>
      </PageHeader>

      {/* 拓扑提示 */}
      {sysInfo && (
        <Card className="mb-4 border-border bg-card">
          <CardContent className="flex flex-wrap items-center gap-x-6 gap-y-2 px-5 py-3 text-[12px]">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <ShieldCheck className="h-3.5 w-3.5 text-phosphor" />
              流量路径：客户端 → <span className="font-mono text-phosphor">WAF 网关</span>（独立入口
              <a
                href={sysInfo.gateway.url}
                target="_blank"
                rel="noreferrer"
                className="ml-1 font-mono text-phosphor hover:underline"
              >
                {sysInfo.gateway.url.replace(/^https?:\/\//, "")}
              </a>
              ）→ 下游业务站点
            </span>
            <span className="text-muted-foreground/70">
              生产接入：将业务域名 CNAME 到网关入口，并在应用上配置该域名
            </span>
          </CardContent>
        </Card>
      )}

      <Card className="border-border bg-card">
        <CardContent className="px-0 py-0">
          {!apps ? (
            <div className="p-6">
              <Skeleton className="h-40 w-full bg-muted/40" />
            </div>
          ) : apps.length === 0 ? (
            <div className="flex h-40 items-center justify-center text-[13px] text-muted-foreground">
              尚未接入任何应用，点击右上角「接入应用」开始
            </div>
          ) : (
            <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left">
              <thead>
                <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  <th className="px-5 py-2.5 font-medium">应用</th>
                  <th className="py-2.5 font-medium">业务访问地址（经 WAF 网关）</th>
                  <th className="py-2.5 font-medium">下游上游</th>
                  <th className="py-2.5 font-medium">模式</th>
                  <th className="py-2.5 font-medium">规则集</th>
                  <th className="py-2.5 font-medium">状态</th>
                  <th className="py-2.5 pr-5 text-right font-medium">操作</th>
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
                              {formatTime(app.created_at)} 接入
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
                                业务域名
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
                          {app.mode === "protection" ? "拦截模式" : "检测模式"}
                        </Badge>
                      </td>
                      <td className="py-3 text-[12px] text-muted-foreground">
                        {boundSet ? `${boundSet.name} v${boundSet.version}` : "默认规则集"}
                      </td>
                      <td className="py-3">
                        <StatusDot on={app.enabled} label={app.enabled ? "防护中" : "已停用"} />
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
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="border-border bg-card sm:max-w-[520px]">
          <DialogHeader>
            <DialogTitle className="text-[15px]">
              {editing ? `编辑应用 · ${editing.name}` : "接入新应用"}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-1">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">应用名称</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="例如：官网前台"
                  className="border-input bg-raised text-[13px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">
                  接入标识 (slug，预览路径用)
                </Label>
                <Input
                  value={form.slug}
                  onChange={(e) => setForm({ ...form, slug: e.target.value })}
                  placeholder="my-app"
                  className="border-input bg-raised font-mono text-[13px]"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                业务域名（生产模式按 Host 路由，需 CNAME 到 WAF 网关）
              </Label>
              <Input
                value={form.domain}
                onChange={(e) => setForm({ ...form, domain: e.target.value })}
                placeholder="shop.example.com（可选）"
                className="border-input bg-raised font-mono text-[13px]"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">
                下游上游地址（WAF 检测通过后转发到此地址）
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
                <Label className="text-[12px] text-muted-foreground">防护模式</Label>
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
                    <SelectItem value="protection">拦截模式（命中即阻断）</SelectItem>
                    <SelectItem value="detection">检测模式（仅记录告警）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12px] text-muted-foreground">绑定规则集</Label>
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
                    <SelectItem value="__default__">默认规则集</SelectItem>
                    {ruleSets.map((s) => (
                      <SelectItem key={s.id} value={s.id}>
                        {s.name} v{s.version}
                        {s.status !== "active" ? "（未激活）" : ""}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">描述</Label>
              <Textarea
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder="应用用途说明（可选）"
                rows={2}
                className="border-input bg-raised text-[13px]"
              />
            </div>
            {form.slug && sysInfo && (
              <div className="space-y-1 rounded-md border border-phosphor/20 bg-phosphor/5 px-3 py-2 font-mono text-[11.5px] text-phosphor">
                <div>预览访问：{sysInfo.gateway.url}/{form.slug}/…</div>
                {form.domain && <div>生产访问：https://{form.domain}/（CNAME → 网关入口）</div>}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setDialogOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              onClick={save}
              disabled={saving}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              {saving ? "保存中…" : editing ? "保存修改" : "确认接入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认 */}
      <AlertDialog open={!!deleting} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">确认删除应用？</AlertDialogTitle>
            <AlertDialogDescription className="text-[13px]">
              将删除「{deleting?.name}」及其接入配置，已产生的日志与审计数据保留。此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="border-border bg-transparent">取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={remove}
              className="bg-destructive text-white hover:bg-destructive/85"
            >
              确认删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
