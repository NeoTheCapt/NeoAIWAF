"use client";

import { useEffect, useState } from "react";
import {
  Plus,
  Pencil,
  Trash2,
  GitBranch,
  Sparkles,
  FlaskConical,
  Shield,
  Search,
  CheckCircle2,
  XCircle,
  RefreshCw,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { SeverityBadge, StatusDot, categoryLabel } from "@/components/waf/badges";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/auth/client";
import { useAiGeneration } from "@/app/use-ai-generation";
import { useRuleGeneration, useRuleTarget, type Candidate } from "./rule-generation";
import { useI18n } from "@/lib/i18n";

interface RuleSet {
  id: string;
  name: string;
  version: string;
  source: string;
  status: string;
  is_default: boolean;
  rule_count: number;
  enabled_rule_count: number;
  bound_app_count: number;
}

interface Rule {
  id: string;
  rule_set_id: string;
  rule_id: number;
  name: string;
  category: string;
  severity: string;
  action: "block" | "log";
  enabled: boolean;
  variables: string | null;
  operator: string | null;
  pattern: string | null;
  sec_rule: string;
  created_at: string;
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const CATEGORIES = ["sqli", "xss", "lfi", "rce", "rfi", "scanner", "protocol", "encoding", "custom"];

const RULE_PLACEHOLDER = `SecRule ARGS "@rx (?i)<\\\\s*script" "id:9002001,phase:2,deny,status:403,msg:'XSS: script tag',severity:'CRITICAL',tag:'xss'"`;

export default function RulesPage() {
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const generation = useAiGeneration();
  const SOURCE_LABEL: Record<string, string> = {
    builtin: t.rules.sourceBuiltin,
    custom: t.rules.sourceCustom,
    ai: t.rules.sourceAi,
  };
  const STATUS_LABEL: Record<string, string> = {
    active: t.rules.statusActive,
    draft: t.rules.statusDraft,
    archived: t.rules.statusArchived,
  };
  const [sets, setSets] = useState<RuleSet[] | null>(null);
  const { activeSetId, setActiveSetId, revision: aiRevision, generating } = useRuleTarget();
  const activeSet = sets?.find(s => s.id === activeSetId) ?? null;
  const loadedSetId = activeSet?.id;
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 50;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const [filter, updateFilter] = useState({ category: "", severity: "", q: "", enabled: "" });

  const [ruleDialog, setRuleDialog] = useState<{ open: boolean; editing: Rule | null }>({
    open: false,
    editing: null,
  });
  const [secRuleText, setSecRuleText] = useState("");
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<Rule | null>(null);

  const [aiOpen, setAiOpen] = useState(false);
  const [testOpen, setTestOpen] = useState(false);
  const [cloneOpen, setCloneOpen] = useState(false);
  const [cloneVersion, setCloneVersion] = useState("");
  const [syncing, setSyncing] = useState(false);

  const [setsRevision, setSetsRevision] = useState(0);
  const [rulesRevision, setRulesRevision] = useState(0);
  const [setsFailed, setSetsFailed] = useState(false);
  const [rulesFailed, setRulesFailed] = useState(false);
  const [cloning, setCloning] = useState(false);
  const loadSets = () => setSetsRevision(n => n + 1);
  const loadRules = () => setRulesRevision(n => n + 1);

  function setFilter(next: typeof filter) {
    setPage(1);
    updateFilter(next);
  }

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      setSetsFailed(false);
      try {
        const res = await fetch("/api/rulesets", { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<{ items: RuleSet[] }>;
        if (signal.aborted) return;
        if (!res.ok || !json.success || !json.data) throw new Error(json.error ?? t.rules.loadSetsFailed);
        const { items } = json.data;
        setSets(items);
        setActiveSetId(prev => prev && items.some(s => s.id === prev)
          ? prev : (items.find(s => s.is_default) ?? items[0])?.id ?? null);
        if (!items.length) {
          setRules([]);
          setTotal(0);
        }
      } catch (err) {
        if (signal.aborted) return;
        setSetsFailed(true);
        toast.error(err instanceof Error ? err.message : t.rules.loadSetsFailed);
      }
    }
    void load();
    return () => controller.abort();
  }, [setsRevision, aiRevision, setActiveSetId, t.rules.loadSetsFailed]);

  useEffect(() => {
    if (!loadedSetId) return;
    const controller = new AbortController();
    const { signal } = controller;
    const sp = new URLSearchParams({ set_id: loadedSetId, page: String(page), page_size: String(pageSize) });
    for (const [key, value] of Object.entries(filter)) {
      if (value) sp.set(key, value);
    }
    async function load() {
      setRules(null);
      setRulesFailed(false);
      try {
        const res = await fetch(`/api/rules?${sp}`, { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<{ items: Rule[]; total: number }>;
        if (signal.aborted) return;
        if (res.status === 416 && page > 1) {
          setPage(1);
          return;
        }
        if (!res.ok || !json.success || !json.data) throw new Error(json.error ?? t.rules.loadRulesFailed);
        const last = Math.max(1, Math.ceil(json.data.total / pageSize));
        if (page > last) {
          setPage(last);
          return;
        }
        setRules(json.data.items);
        setTotal(json.data.total);
      } catch (err) {
        if (signal.aborted) return;
        setRulesFailed(true);
        setTotal(0);
        toast.error(err instanceof Error ? err.message : t.rules.loadRulesFailed);
      }
    }
    void load();
    return () => controller.abort();
  }, [loadedSetId, aiRevision, filter, page, rulesRevision, t.rules.loadRulesFailed]);

  async function toggleRule(rule: Rule) {
    const res = await fetch(`/api/rules/${rule.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: !rule.enabled }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      loadRules();
      loadSets();
    } else {
      toast.error(json.error ?? t.rules.opFailed);
    }
  }

  async function saveRule() {
    if (!secRuleText.trim()) {
      toast.error(t.rules.contentRequired);
      return;
    }
    setSaving(true);
    try {
      const editing = ruleDialog.editing;
      const res = await fetch(editing ? `/api/rules/${editing.id}` : "/api/rules", {
        method: editing ? "PATCH" : "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(
          editing
            ? { sec_rule: secRuleText }
            : { rule_set_id: activeSetId, sec_rule: secRuleText }
        ),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (!json.success) throw new Error(json.error ?? t.rules.saveFailed);
      toast.success(editing ? t.rules.updated : t.rules.created);
      setRuleDialog({ open: false, editing: null });
      loadRules();
      loadSets();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t.rules.saveFailed);
    } finally {
      setSaving(false);
    }
  }

  async function removeRule() {
    if (!deleting) return;
    const res = await fetch(`/api/rules/${deleting.id}`, { method: "DELETE" });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success(t.rules.deleted);
      setDeleting(null);
      loadRules();
      loadSets();
    } else {
      toast.error(json.error ?? t.rules.deleteFailed);
    }
  }

  async function setSetStatus(set: RuleSet, status: string) {
    const res = await fetch(`/api/rulesets/${set.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success(status === "active" ? t.rules.activated : t.rules.archivedToast);
      loadSets();
    } else {
      toast.error(json.error ?? t.rules.opFailed);
    }
  }

  async function makeDefault(set: RuleSet) {
    const res = await fetch(`/api/rulesets/${set.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ is_default: true }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success(fmt(t.rules.defaultSet, { name: `${set.name} v${set.version}` }));
      loadSets();
    } else {
      toast.error(json.error ?? t.rules.opFailed);
    }
  }

  interface SyncReport {
    status: "synced" | "already_latest";
    from_version: string;
    to_version: string;
    added: number;
    updated: number;
    removed: number;
    total_upstream: number;
    skipped_unsupported: number;
    data_files_updated: number;
  }

  async function syncUpstream(set: RuleSet) {
    if (syncing) return;
    setSyncing(true);
    try {
      const res = await fetch(`/api/rulesets/${set.id}/sync-upstream`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      const json = (await res.json()) as ApiJson<SyncReport>;
      if (json.success && json.data) {
        const r = json.data;
        if (r.status === "already_latest") {
          toast.success(fmt(t.rules.syncUpToDate, { version: r.to_version }));
        } else {
          toast.success(
            fmt(t.rules.syncReport, {
              from: r.from_version,
              to: r.to_version,
              added: r.added,
              updated: r.updated,
              removed: r.removed,
            })
          );
        }
        loadSets();
        loadRules();
      } else {
        toast.error(json.error ?? t.rules.syncFailed);
      }
    } catch {
      toast.error(t.rules.syncFailed);
    } finally {
      setSyncing(false);
    }
  }

  async function cloneSet() {
    if (!activeSet || cloning) return;
    setCloning(true);
    try {
      const res = await fetch(`/api/rulesets/${activeSet.id}/clone`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ version: cloneVersion || undefined }),
      });
      const json = (await res.json()) as ApiJson<{ version: string }>;
      if (json.success && json.data) {
        toast.success(fmt(t.rules.clonedToast, { version: json.data.version }));
        setCloneOpen(false);
        setCloneVersion("");
        loadSets();
      } else {
        toast.error(json.error ?? t.rules.cloneFailed);
      }
    } catch {
      toast.error(t.rules.cloneFailed);
    } finally {
      setCloning(false);
    }
  }

  return (
    <div>
      <PageHeader
        title={t.rules.title}
        description={t.rules.description}
      >
        <Button
          variant="outline"
          size="sm"
          onClick={() => setTestOpen(true)}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <FlaskConical className="mr-1 h-3.5 w-3.5" />
          {t.rules.sandbox}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setAiOpen(true)}
          disabled={generation === false || !sets}
          className="border-phosphor/40 bg-phosphor/10 text-phosphor hover:bg-phosphor/20"
        >
          <Sparkles className="mr-1 h-3.5 w-3.5" />
          {generation === false ? t.common.aiDisabled : generating ? t.rules.aiGenerating : t.rules.aiGenerate}
        </Button>
        <Button
          size="sm"
          onClick={() => {
            setRuleDialog({ open: true, editing: null });
            setSecRuleText("");
          }}
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Plus className="mr-1 h-3.5 w-3.5" />
          {t.rules.create}
        </Button>
      </PageHeader>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-4">
        {/* 规则集列表 */}
        <Card className="h-fit border-border bg-card xl:col-span-1">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              {t.rules.ruleSetsTitle}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 px-3 pb-3">
            {setsFailed ? (
              <Button variant="outline" onClick={loadSets}>{t.common.retry}</Button>
            ) : !sets ? (
              <Skeleton className="h-48 w-full bg-muted/40" />
            ) : (
              sets.map((s) => (
                <button
                  key={s.id}
                  onClick={() => { setPage(1); setActiveSetId(s.id); }}
                  className={cn(
                    "w-full rounded-md border px-3 py-2.5 text-left transition-colors duration-150",
                    s.id === activeSetId
                      ? "border-phosphor/40 bg-phosphor/5"
                      : "border-border bg-transparent hover:bg-raised"
                  )}
                >
                  <div className="flex items-center gap-2">
                    <Shield
                      className={cn(
                        "h-3.5 w-3.5",
                        s.id === activeSetId ? "text-phosphor" : "text-muted-foreground"
                      )}
                    />
                    <span className="truncate text-[13px] font-medium text-foreground">
                      {s.name}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[10.5px] text-muted-foreground">
                      v{s.version}
                    </span>
                    <Badge
                      variant="outline"
                      className="border-border font-mono text-[9.5px] uppercase text-muted-foreground"
                    >
                      {SOURCE_LABEL[s.source] ?? s.source}
                    </Badge>
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-mono text-[9.5px] uppercase",
                        s.status === "active"
                          ? "border-phosphor/40 bg-phosphor/10 text-phosphor"
                          : s.status === "draft"
                            ? "border-[#fbbf24]/40 bg-[#fbbf24]/10 text-[#fbbf24]"
                            : "border-border text-muted-foreground"
                      )}
                    >
                      {STATUS_LABEL[s.status] ?? s.status}
                    </Badge>
                    {s.is_default && (
                      <Badge
                        variant="outline"
                        className="border-[#60a5fa]/40 bg-[#60a5fa]/10 font-mono text-[9.5px] uppercase text-[#60a5fa]"
                      >
                        {t.common.default}
                      </Badge>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[10.5px] text-muted-foreground">
                    {fmt(t.rules.enabledCount, { enabled: s.enabled_rule_count, total: s.rule_count })}
                    {" · "}
                    {fmt(t.rules.boundApps, { n: s.bound_app_count ?? 0 })}
                  </div>
                </button>
              ))
            )}
          </CardContent>
        </Card>

        {/* 规则表格 */}
        <Card className="border-border bg-card xl:col-span-3">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
                {activeSet
                  ? `${activeSet.name} v${activeSet.version} · ${fmt(t.rules.ruleCount, { total })}`
                  : t.rules.listTitle}
              </CardTitle>
              {activeSet && (
                <div className="flex items-center gap-1.5">
                  {profile && profile.role === "admin" && activeSet.source === "crs-official" && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={syncing}
                      className="h-7 border-[#60a5fa]/40 bg-transparent text-[11.5px] text-[#60a5fa] hover:bg-[#60a5fa]/10"
                      onClick={() => syncUpstream(activeSet)}
                    >
                      <RefreshCw className={cn("mr-1 h-3 w-3", syncing && "animate-spin")} />
                      {syncing ? t.rules.syncing : t.rules.syncUpstream}
                    </Button>
                  )}
                  {activeSet.status !== "active" && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-phosphor/40 bg-transparent text-[11.5px] text-phosphor hover:bg-phosphor/10"
                      onClick={() => setSetStatus(activeSet, "active")}
                    >
                      {t.rules.activateVersion}
                    </Button>
                  )}
                  {activeSet.status === "active" && !activeSet.is_default && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                      onClick={() => makeDefault(activeSet)}
                    >
                      {t.rules.makeDefault}
                    </Button>
                  )}
                  {activeSet.status === "active" && !activeSet.is_default && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                      onClick={() => setSetStatus(activeSet, "archived")}
                    >
                      {t.rules.archive}
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                    onClick={() => setCloneOpen(true)}
                  >
                    <GitBranch className="mr-1 h-3 w-3" />
                    {t.rules.cloneVersion}
                  </Button>
                </div>
              )}
            </div>
            {/* 过滤器 */}
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={filter.q}
                  onChange={(e) => setFilter({ ...filter, q: e.target.value })}
                  placeholder={t.rules.searchPlaceholder}
                  className="h-8 w-48 border-input bg-raised pl-8 text-[12.5px]"
                />
              </div>
              <Select
                value={filter.category || "__all__"}
                onValueChange={(v) => setFilter({ ...filter, category: v === "__all__" ? "" : v })}
              >
                <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder={t.rules.allCategories} />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">{t.rules.allCategories}</SelectItem>
                  {CATEGORIES.map((c) => (
                    <SelectItem key={c} value={c}>
                      {categoryLabel(c, t.category)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={filter.severity || "__all__"}
                onValueChange={(v) => setFilter({ ...filter, severity: v === "__all__" ? "" : v })}
              >
                <SelectTrigger className="h-8 w-32 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder={t.rules.allSeverities} />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">{t.rules.allSeverities}</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
              <Select
                value={filter.enabled || "__all__"}
                onValueChange={(v) => setFilter({ ...filter, enabled: v === "__all__" ? "" : v })}
              >
                <SelectTrigger className="h-8 w-28 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder={t.rules.allStatus} />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">{t.rules.allStatus}</SelectItem>
                  <SelectItem value="true">{t.common.enabled}</SelectItem>
                  <SelectItem value="false">{t.common.disabled}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            {rulesFailed ? (
              <div className="p-5"><Button variant="outline" onClick={loadRules}>{t.common.retry}</Button></div>
            ) : !rules ? (
              <div className="p-6">
                <Skeleton className="h-64 w-full bg-muted/40" />
              </div>
            ) : rules.length === 0 ? (
              <div className="flex h-40 items-center justify-center text-[13px] text-muted-foreground">
                {t.rules.empty}
              </div>
            ) : (
              <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] text-left">
                <thead>
                  <tr className="border-y border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-5 py-2 font-medium">{t.rules.tableId}</th>
                    <th className="py-2 font-medium">{t.rules.tableRule}</th>
                    <th className="py-2 font-medium">{t.rules.tableCategory}</th>
                    <th className="py-2 font-medium">{t.rules.tableSeverity}</th>
                    <th className="py-2 font-medium">{t.rules.tableAction}</th>
                    <th className="py-2 font-medium">{t.rules.tableCreatedAt}</th>
                    <th className="py-2 font-medium">{t.common.status}</th>
                    <th className="py-2 pr-5 text-right font-medium">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id} className="row-glow border-b border-border/60">
                      <td className="px-5 py-2.5 font-mono text-[11.5px] text-muted-foreground">
                        {rule.rule_id}
                      </td>
                      <td className="max-w-[280px] py-2.5">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-[12.5px] text-foreground">{rule.name}</span>
                          {activeSet?.source === "ai" && (
                            <Badge
                              variant="outline"
                              className="shrink-0 border-phosphor/40 bg-phosphor/10 px-1 py-0 font-mono text-[9px] uppercase text-phosphor"
                            >
                              {t.rules.sourceAi}
                            </Badge>
                          )}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground">
                          {rule.variables} {rule.operator} {rule.pattern}
                        </div>
                      </td>
                      <td className="py-2.5 text-[12px]">{categoryLabel(rule.category, t.category)}</td>
                      <td className="py-2.5">
                        <SeverityBadge value={rule.severity} />
                      </td>
                      <td className="py-2.5">
                        <span
                          className={cn(
                            "font-mono text-[10.5px] uppercase",
                            rule.action === "block" ? "text-[#fb4d6d]" : "text-[#fbbf24]"
                          )}
                        >
                          {rule.action === "block" ? t.rules.actionBlock : t.rules.actionLog}
                        </span>
                      </td>
                      <td className="py-2.5 font-mono text-[11px] whitespace-nowrap text-muted-foreground">
                        {new Date(rule.created_at).toLocaleString("zh-CN", {
                          year: "numeric",
                          month: "2-digit",
                          day: "2-digit",
                          hour: "2-digit",
                          minute: "2-digit",
                          hour12: false,
                        })}
                      </td>
                      <td className="py-2.5">
                        <StatusDot on={rule.enabled} label={rule.enabled ? t.common.enabled : t.common.disabled} />
                      </td>
                      <td className="py-2.5 pr-5">
                        <div className="flex items-center justify-end gap-1.5">
                          <Switch
                            checked={rule.enabled}
                            onCheckedChange={() => toggleRule(rule)}
                          />
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-foreground"
                            onClick={() => {
                              setRuleDialog({ open: true, editing: rule });
                              setSecRuleText(rule.sec_rule);
                            }}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-destructive"
                            onClick={() => setDeleting(rule)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
            {rules && !rulesFailed && totalPages > 1 && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-xs">
                <span>{fmt(t.logs.pagination, { total, page, totalPages })}</span>
                <div className="flex gap-2">
                  <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(page - 1)}>
                    {t.secLogs.prev}
                  </Button>
                  <Button size="sm" variant="outline" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>
                    {t.secLogs.next}
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* 新建/编辑规则 */}
      <Dialog
        open={ruleDialog.open}
        onOpenChange={(v) => setRuleDialog({ open: v, editing: null })}
      >
        <DialogContent className="border-border bg-card sm:max-w-[640px]">
          <DialogHeader>
            <DialogTitle className="text-[15px]">
              {ruleDialog.editing
                ? fmt(t.rules.dialogEdit, { id: ruleDialog.editing.rule_id })
                : t.rules.dialogCreate}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label className="text-[12px] text-muted-foreground">
              {t.rules.secRuleLabel}
            </Label>
            <Textarea
              value={secRuleText}
              onChange={(e) => setSecRuleText(e.target.value)}
              placeholder={RULE_PLACEHOLDER}
              rows={5}
              className="border-input bg-raised font-mono text-[12px] leading-relaxed"
            />
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              {t.rules.secRuleHint}
            </p>
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setRuleDialog({ open: false, editing: null })}
            >
              {t.common.cancel}
            </Button>
            <Button
              size="sm"
              onClick={saveRule}
              disabled={saving}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              {saving ? t.rules.saving : t.rules.validateAndSave}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认 */}
      <AlertDialog open={!!deleting} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">
              {fmt(t.rules.deleteTitle, { id: deleting?.rule_id ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-[12.5px] text-muted-foreground">
              {fmt(t.rules.deleteDescription, { name: deleting?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="border-border bg-transparent">{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              onClick={removeRule}
              className="bg-destructive text-white hover:bg-destructive/85"
            >
              {t.common.confirmDelete}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 克隆版本 */}
      <Dialog open={cloneOpen} onOpenChange={setCloneOpen}>
        <DialogContent className="border-border bg-card sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[15px]">{t.rules.cloneTitle}</DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label className="text-[12px] text-muted-foreground">
              {t.rules.cloneVersionLabel}
            </Label>
            <Input
              value={cloneVersion}
              onChange={(e) => setCloneVersion(e.target.value)}
              placeholder={fmt(t.rules.cloneVersionPlaceholder, { version: activeSet?.version ?? "1.0.0" })}
              className="border-input bg-raised font-mono text-[13px]"
            />
            <p className="text-[11px] text-muted-foreground">
              {fmt(t.rules.cloneDescription, {
                name: `${activeSet?.name ?? ""} v${activeSet?.version ?? ""}`,
                count: activeSet?.rule_count ?? 0,
              })}
            </p>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloneOpen(false)}>
              {t.common.cancel}
            </Button>
            <Button
              size="sm"
              disabled={cloning}
              onClick={cloneSet}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              {t.rules.cloneConfirm}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AiGenerateDialog
        open={aiOpen}
        onOpenChange={setAiOpen}
        ruleSet={activeSet}
      />
      <RuleTestDialog open={testOpen} onOpenChange={setTestOpen} />
    </div>
  );
}

/* ---------------- AI 生成规则弹窗 ---------------- */

function AiGenerateDialog({
  open,
  onOpenChange,
  ruleSet,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  ruleSet: RuleSet | null;
}) {
  const { t, fmt } = useI18n();
  const { draft, update, signal, refresh } = useRuleGeneration();
  const { description, intel, generating, candidates, saving, error } = draft;

  async function generate() {
    if (generating || saving !== null) return;
    if (!description.trim()) {
      toast.error(t.rules.aiDescRequired);
      return;
    }
    const requestSignal = signal();
    update({ generating: true, candidates: [], error: undefined });
    try {
      const res = await fetch("/api/ai/generate-rule", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ description, threat_intel: intel || undefined, count: 3 }),
        signal: requestSignal,
      });
      const json = (await res.json()) as ApiJson<{ candidates: Candidate[] }>;
      if (requestSignal?.aborted) return;
      if (!res.ok || !json.success || !json.data) throw new Error(json.error ?? t.rules.aiFailed);
      update({ generating: false, candidates: json.data.candidates });
      if (json.data.candidates.every(c => !c.valid)) toast.warning(t.rules.aiAllInvalid);
    } catch (err) {
      if (!requestSignal?.aborted) update({ generating: false, error: err instanceof Error ? err.message : t.rules.aiFailed });
    }
  }

  async function adopt(candidate: Candidate, idx: number) {
    if (saving !== null || generating || !candidate.valid || candidate.saved) return;
    if (!ruleSet) {
      toast.error(t.rules.aiSelectSet);
      return;
    }
    const requestSignal = signal();
    update({ saving: idx, error: undefined });
    try {
      const res = await fetch("/api/rules", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ rule_set_id: ruleSet.id, sec_rule: candidate.sec_rule, enabled: false }),
        signal: requestSignal,
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (requestSignal?.aborted) return;
      if (!res.ok || !json.success) throw new Error(json.error ?? t.rules.aiAdoptFailed);
      update({ saving: null, candidates: candidates.map((c, i) => i === idx ? { ...c, saved: true } : c) });
      toast.success(t.rules.aiAdopted);
      refresh();
    } catch (err) {
      if (!requestSignal?.aborted) update({ saving: null, error: err instanceof Error ? err.message : t.rules.aiAdoptFailed });
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto border-border bg-card sm:max-w-[720px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-[15px]">
            <Sparkles className="h-4 w-4 text-phosphor" />
            {t.rules.aiTitle}
          </DialogTitle>
          <DialogDescription>
            {ruleSet ? fmt(t.rules.aiTarget, { name: ruleSet.name }) : t.rules.aiSelectSet}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{t.rules.aiSceneLabel}</Label>
            <Textarea
              value={description}
              onChange={(e) => update({ description: e.target.value })}
              placeholder={t.rules.aiScenePlaceholder}
              rows={3}
              className="border-input bg-raised text-[13px]"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">
              {t.rules.aiIntelLabel}
            </Label>
            <Textarea
              value={intel}
              onChange={(e) => update({ intel: e.target.value })}
              placeholder={t.rules.aiIntelPlaceholder}
              rows={2}
              className="border-input bg-raised font-mono text-[12px]"
            />
          </div>
          <Button
            onClick={generate}
            disabled={generating || saving !== null}
            size="sm"
            className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
          >
            <Sparkles className="mr-1 h-3.5 w-3.5" />
            {generating ? t.rules.aiGenerating : t.rules.aiGenerateBtn}
          </Button>

          {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
          {candidates.length > 0 && (
            <div className="space-y-3 pt-2">
              {candidates.map((c, idx) => (
                <div
                  key={idx}
                  className={cn(
                    "rounded-md border p-3",
                    c.valid ? "border-border bg-raised/50" : "border-destructive/40 bg-destructive/5"
                  )}
                >
                  <div className="mb-2 flex items-center justify-between">
                    <span className="flex items-center gap-1.5 text-[12px]">
                      {c.valid ? (
                        <span className="flex items-center gap-1 text-phosphor">
                          <CheckCircle2 className="h-3.5 w-3.5" /> {t.rules.aiValid}
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-destructive">
                          <XCircle className="h-3.5 w-3.5" /> {c.error ?? t.rules.aiInvalid}
                        </span>
                      )}
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!c.valid || c.saved || saving !== null || !ruleSet}
                      onClick={() => adopt(c, idx)}
                      className="h-7 border-phosphor/40 bg-transparent text-[11.5px] text-phosphor hover:bg-phosphor/10"
                    >
                      {c.saved ? t.rules.aiAdoptedBtn : saving === idx ? t.common.saving : t.rules.aiAdoptBtn}
                    </Button>
                  </div>
                  <pre className="overflow-x-auto rounded border border-border bg-[#090e15] p-2.5 font-mono text-[11.5px] leading-relaxed text-foreground">
                    {c.sec_rule}
                  </pre>
                  {c.explanation && (
                    <p className="mt-2 text-[12px] leading-relaxed text-muted-foreground">
                      {c.explanation}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

/* ---------------- 规则调试弹窗 ---------------- */

function RuleTestDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
}) {
  const { t } = useI18n();
  const [secRule, setSecRule] = useState(
    `SecRule ARGS "@detectSQLi" "id:9001005,phase:2,deny,status:403,msg:'SQLi heuristic',severity:'CRITICAL',tag:'sqli'"`
  );
  const [method, setMethod] = useState("GET");
  const [uri, setUri] = useState("/search?q=1' OR '1'='1");
  const [bodyText, setBodyText] = useState("");
  const [headerUA, setHeaderUA] = useState("Mozilla/5.0");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<{
    blocked: boolean;
    matches: Array<{
      ruleId: number;
      variable: string;
      value: string;
      msg: string;
      action: string;
    }>;
  } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  async function runTest() {
    setTesting(true);
    setResult(null);
    setTestError(null);
    try {
      const res = await fetch("/api/rules/test", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          sec_rule: secRule,
          input: {
            method,
            uri,
            body: bodyText || undefined,
            headers: { "user-agent": headerUA },
          },
        }),
      });
      const raw = await res.text();
      let json: ApiJson<{
        blocked: boolean;
        matches: Array<{
          ruleId: number;
          variable: string;
          value: string;
          msg: string;
          action: string;
        }>;
      }>;
      try {
        json = JSON.parse(raw) as typeof json;
      } catch {
        throw new Error(t.rules.sandboxUnavailable);
      }
      if (!json.success || !json.data) throw new Error(json.error ?? t.rules.sandboxFailed);
      setResult(json.data);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : t.rules.sandboxFailed);
    } finally {
      setTesting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto border-border bg-card sm:max-w-[720px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-[15px]">
            <FlaskConical className="h-4 w-4 text-phosphor" />
            {t.rules.sandboxTitle}
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{t.rules.sandboxSecRuleLabel}</Label>
            <Textarea
              value={secRule}
              onChange={(e) => setSecRule(e.target.value)}
              rows={3}
              className="border-input bg-raised font-mono text-[12px]"
            />
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-6">
            <div className="space-y-1.5 sm:col-span-1">
              <Label className="text-[12px] text-muted-foreground">{t.rules.sandboxMethod}</Label>
              <Select value={method} onValueChange={setMethod}>
                <SelectTrigger className="border-input bg-raised font-mono text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  {["GET", "POST", "PUT", "DELETE"].map((m) => (
                    <SelectItem key={m} value={m}>
                      {m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5 sm:col-span-3">
              <Label className="text-[12px] text-muted-foreground">{t.rules.sandboxUri}</Label>
              <Input
                value={uri}
                onChange={(e) => setUri(e.target.value)}
                className="border-input bg-raised font-mono text-[12px]"
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label className="text-[12px] text-muted-foreground">User-Agent</Label>
              <Input
                value={headerUA}
                onChange={(e) => setHeaderUA(e.target.value)}
                className="border-input bg-raised font-mono text-[12px]"
              />
            </div>
          </div>
          {(method === "POST" || method === "PUT") && (
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">{t.rules.sandboxBody}</Label>
              <Textarea
                value={bodyText}
                onChange={(e) => setBodyText(e.target.value)}
                rows={2}
                placeholder="username=admin&password=..."
                className="border-input bg-raised font-mono text-[12px]"
              />
            </div>
          )}
          <Button
            onClick={runTest}
            disabled={testing}
            size="sm"
            className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
          >
            {testing ? t.rules.sandboxRunning : t.rules.sandboxRun}
          </Button>

          {testError && (
            <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-[12.5px] text-destructive">
              {testError}
            </div>
          )}
          {result && (
            <div
              className={cn(
                "rounded-md border p-3",
                result.blocked
                  ? "border-destructive/40 bg-destructive/5"
                  : "border-phosphor/30 bg-phosphor/5"
              )}
            >
              <div className="mb-2 text-[13px] font-medium">
                {result.blocked ? (
                  <span className="text-destructive">{t.rules.sandboxBlocked}</span>
                ) : result.matches.length > 0 ? (
                  <span className="text-[#fbbf24]">{t.rules.sandboxLogged}</span>
                ) : (
                  <span className="text-phosphor">{t.rules.sandboxPassed}</span>
                )}
              </div>
              {result.matches.length > 0 && (
                <div className="space-y-1.5">
                  {result.matches.map((m, i) => (
                    <div
                      key={i}
                      className="rounded border border-border bg-[#090e15] px-2.5 py-1.5 font-mono text-[11.5px]"
                    >
                      <span className="text-muted-foreground">#{m.ruleId}</span>{" "}
                      <span className="text-foreground">{m.msg}</span>
                      <span className="ml-2 text-[#fbbf24]">{m.variable}</span>
                      <span className="ml-2 break-all text-muted-foreground">
                        = {m.value.slice(0, 120)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
