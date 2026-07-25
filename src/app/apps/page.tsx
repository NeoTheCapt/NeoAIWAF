"use client";

import { useEffect, useState, useCallback } from "react";
import { Plus, Pencil, Trash2, ExternalLink, Globe } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { StatusDot } from "@/components/waf/badges";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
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
import { Skeleton } from "@/components/ui/skeleton";
import { formatTime } from "@/lib/format";

interface App {
  id: string;
  name: string;
  slug: string;
  upstream: string;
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

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const EMPTY_FORM = {
  name: "",
  slug: "",
  upstream: "",
  description: "",
  mode: "protection" as "protection" | "detection",
  rule_set_id: "" as string,
};

export default function AppsPage() {
  const [apps, setApps] = useState<App[] | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSet[]>([]);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<App | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<App | null>(null);

  const load = useCallback(async () => {
    const [appsRes, setsRes] = await Promise.all([
      fetch("/api/apps", { cache: "no-store" }),
      fetch("/api/rulesets", { cache: "no-store" }),
    ]);
    const appsJson = (await appsRes.json()) as ApiJson<{ items: App[] }>;
    const setsJson = (await setsRes.json()) as ApiJson<{ items: RuleSet[] }>;
    if (appsJson.success && appsJson.data) setApps(appsJson.data.items);
    else toast.error(appsJson.error ?? "加载应用失败");
    if (setsJson.success && setsJson.data) setRuleSets(setsJson.data.items);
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
      upstream: app.upstream,
      description: app.description ?? "",
      mode: app.mode,
      rule_set_id: app.rule_set_id ?? "",
    });
    setDialogOpen(true);
  }

  async function save() {
    if (!form.name.trim() || !form.slug.trim() || !form.upstream.trim()) {
      toast.error("名称、接入标识、上游地址均为必填");
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: form.name,
        slug: form.slug,
        upstream: form.upstream,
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
        description="以反向代理方式接入 Web 应用，流量经 WAF 引擎检测后转发至上游"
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
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  <th className="px-5 py-2.5 font-medium">应用</th>
                  <th className="py-2.5 font-medium">接入地址</th>
                  <th className="py-2.5 font-medium">上游</th>
                  <th className="py-2.5 font-medium">模式</th>
                  <th className="py-2.5 font-medium">规则集</th>
                  <th className="py-2.5 font-medium">状态</th>
                  <th className="py-2.5 pr-5 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody>
                {apps.map((app) => {
                  const boundSet = ruleSets.find((s) => s.id === app.rule_set_id);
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
                        <a
                          href={`/gateway/${app.slug}/`}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-[12px] text-phosphor hover:underline"
                        >
                          /gateway/{app.slug}/ <ExternalLink className="h-3 w-3" />
                        </a>
                      </td>
                      <td className="max-w-[220px] truncate py-3 font-mono text-[12px] text-muted-foreground">
                        {app.upstream}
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
            <div className="grid grid-cols-2 gap-3">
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
                  接入标识 (slug，字母/数字/中划线)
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
                上游地址（支持 {"{PORT}"} 占位符指代本服务端口）
              </Label>
              <Input
                value={form.upstream}
                onChange={(e) => setForm({ ...form, upstream: e.target.value })}
                placeholder="http://127.0.0.1:{PORT}/api/demo-app"
                className="border-input bg-raised font-mono text-[13px]"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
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
            {form.slug && (
              <div className="rounded-md border border-phosphor/20 bg-phosphor/5 px-3 py-2 font-mono text-[11.5px] text-phosphor">
                接入后访问路径：/gateway/{form.slug || "<slug>"}/…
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
            <AlertDialogTitle className="text-[15px]">删除应用「{deleting?.name}」？</AlertDialogTitle>
            <AlertDialogDescription className="text-[12.5px] text-muted-foreground">
              删除后该应用的代理入口将立即失效，已产生的日志会保留但不再关联应用。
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
