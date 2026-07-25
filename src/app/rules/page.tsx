"use client";

import { useEffect, useState, useCallback } from "react";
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

interface RuleSet {
  id: string;
  name: string;
  version: string;
  source: string;
  status: string;
  is_default: boolean;
  rule_count: number;
  enabled_rule_count: number;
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
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const CATEGORIES = ["sqli", "xss", "lfi", "rce", "rfi", "scanner", "protocol", "encoding", "custom"];
const SOURCE_LABEL: Record<string, string> = { builtin: "内置", custom: "自定义", ai: "AI 生成" };
const STATUS_LABEL: Record<string, string> = { active: "已激活", draft: "草稿", archived: "已归档" };

const RULE_PLACEHOLDER = `SecRule ARGS "@rx (?i)<\\\\s*script" "id:9002001,phase:2,deny,status:403,msg:'XSS: script tag',severity:'CRITICAL',tag:'xss'"`;

export default function RulesPage() {
  const [sets, setSets] = useState<RuleSet[] | null>(null);
  const [activeSetId, setActiveSetId] = useState<string | null>(null);
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState({ category: "", severity: "", q: "", enabled: "" });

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

  const loadSets = useCallback(async () => {
    const res = await fetch("/api/rulesets", { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ items: RuleSet[] }>;
    if (json.success && json.data) {
      setSets(json.data.items);
      setActiveSetId((prev) => {
        if (prev && json.data!.items.some((s) => s.id === prev)) return prev;
        const def = json.data!.items.find((s) => s.is_default) ?? json.data!.items[0];
        return def?.id ?? null;
      });
    } else {
      toast.error(json.error ?? "加载规则集失败");
    }
  }, []);

  const loadRules = useCallback(async () => {
    if (!activeSetId) return;
    setRules(null);
    const sp = new URLSearchParams({ set_id: activeSetId, page_size: "200" });
    if (filter.category) sp.set("category", filter.category);
    if (filter.severity) sp.set("severity", filter.severity);
    if (filter.q) sp.set("q", filter.q);
    if (filter.enabled) sp.set("enabled", filter.enabled);
    const res = await fetch(`/api/rules?${sp.toString()}`, { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ items: Rule[]; total: number }>;
    if (json.success && json.data) {
      setRules(json.data.items);
      setTotal(json.data.total);
    } else {
      toast.error(json.error ?? "加载规则失败");
    }
  }, [activeSetId, filter]);

  useEffect(() => {
    loadSets();
  }, [loadSets]);
  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const activeSet = sets?.find((s) => s.id === activeSetId) ?? null;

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
      toast.error(json.error ?? "操作失败");
    }
  }

  async function saveRule() {
    if (!secRuleText.trim()) {
      toast.error("SecRule 内容不能为空");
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
      if (!json.success) throw new Error(json.error ?? "保存失败");
      toast.success(editing ? "规则已更新" : "规则已创建");
      setRuleDialog({ open: false, editing: null });
      loadRules();
      loadSets();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function removeRule() {
    if (!deleting) return;
    const res = await fetch(`/api/rules/${deleting.id}`, { method: "DELETE" });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success("规则已删除");
      setDeleting(null);
      loadRules();
      loadSets();
    } else {
      toast.error(json.error ?? "删除失败");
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
      toast.success(status === "active" ? "规则集已激活" : "规则集已归档");
      loadSets();
    } else {
      toast.error(json.error ?? "操作失败");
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
      toast.success(`「${set.name} v${set.version}」已设为默认`);
      loadSets();
    } else {
      toast.error(json.error ?? "操作失败");
    }
  }

  async function cloneSet() {
    if (!activeSet) return;
    const res = await fetch(`/api/rulesets/${activeSet.id}/clone`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ version: cloneVersion || undefined }),
    });
    const json = (await res.json()) as ApiJson<{ version: string }>;
    if (json.success && json.data) {
      toast.success(`已克隆为新版本 v${json.data.version}（草稿态）`);
      setCloneOpen(false);
      setCloneVersion("");
      loadSets();
    } else {
      toast.error(json.error ?? "克隆失败");
    }
  }

  return (
    <div>
      <PageHeader
        title="规则管理"
        description="ModSecurity SecRule 维护、启停、版本化管理与 AI 辅助生成"
      >
        <Button
          variant="outline"
          size="sm"
          onClick={() => setTestOpen(true)}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <FlaskConical className="mr-1 h-3.5 w-3.5" />
          规则调试
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setAiOpen(true)}
          className="border-phosphor/40 bg-phosphor/10 text-phosphor hover:bg-phosphor/20"
        >
          <Sparkles className="mr-1 h-3.5 w-3.5" />
          AI 生成规则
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
          新建规则
        </Button>
      </PageHeader>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-4">
        {/* 规则集列表 */}
        <Card className="h-fit border-border bg-card xl:col-span-1">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              规则集版本
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 px-3 pb-3">
            {!sets ? (
              <Skeleton className="h-48 w-full bg-muted/40" />
            ) : (
              sets.map((s) => (
                <button
                  key={s.id}
                  onClick={() => setActiveSetId(s.id)}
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
                        默认
                      </Badge>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[10.5px] text-muted-foreground">
                    {s.enabled_rule_count}/{s.rule_count} 条启用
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
                {activeSet ? `${activeSet.name} v${activeSet.version} · ${total} 条规则` : "规则列表"}
              </CardTitle>
              {activeSet && (
                <div className="flex items-center gap-1.5">
                  {activeSet.status !== "active" && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-phosphor/40 bg-transparent text-[11.5px] text-phosphor hover:bg-phosphor/10"
                      onClick={() => setSetStatus(activeSet, "active")}
                    >
                      激活此版本
                    </Button>
                  )}
                  {activeSet.status === "active" && !activeSet.is_default && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                      onClick={() => makeDefault(activeSet)}
                    >
                      设为默认
                    </Button>
                  )}
                  {activeSet.status === "active" && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                      onClick={() => setSetStatus(activeSet, "archived")}
                    >
                      归档
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 border-border bg-transparent text-[11.5px] text-muted-foreground hover:text-foreground"
                    onClick={() => setCloneOpen(true)}
                  >
                    <GitBranch className="mr-1 h-3 w-3" />
                    克隆新版本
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
                  placeholder="搜索规则名称"
                  className="h-8 w-48 border-input bg-raised pl-8 text-[12.5px]"
                />
              </div>
              <Select
                value={filter.category || "__all__"}
                onValueChange={(v) => setFilter({ ...filter, category: v === "__all__" ? "" : v })}
              >
                <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder="全部分类" />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">全部分类</SelectItem>
                  {CATEGORIES.map((c) => (
                    <SelectItem key={c} value={c}>
                      {categoryLabel(c)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={filter.severity || "__all__"}
                onValueChange={(v) => setFilter({ ...filter, severity: v === "__all__" ? "" : v })}
              >
                <SelectTrigger className="h-8 w-32 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder="全部级别" />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">全部级别</SelectItem>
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
                  <SelectValue placeholder="全部状态" />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="__all__">全部状态</SelectItem>
                  <SelectItem value="true">已启用</SelectItem>
                  <SelectItem value="false">已停用</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            {!rules ? (
              <div className="p-6">
                <Skeleton className="h-64 w-full bg-muted/40" />
              </div>
            ) : rules.length === 0 ? (
              <div className="flex h-40 items-center justify-center text-[13px] text-muted-foreground">
                该规则集下暂无匹配规则
              </div>
            ) : (
              <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left">
                <thead>
                  <tr className="border-y border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-5 py-2 font-medium">ID</th>
                    <th className="py-2 font-medium">规则</th>
                    <th className="py-2 font-medium">分类</th>
                    <th className="py-2 font-medium">级别</th>
                    <th className="py-2 font-medium">动作</th>
                    <th className="py-2 font-medium">状态</th>
                    <th className="py-2 pr-5 text-right font-medium">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id} className="row-glow border-b border-border/60">
                      <td className="px-5 py-2.5 font-mono text-[11.5px] text-muted-foreground">
                        {rule.rule_id}
                      </td>
                      <td className="max-w-[280px] py-2.5">
                        <div className="truncate text-[12.5px] text-foreground">{rule.name}</div>
                        <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground">
                          {rule.variables} {rule.operator} {rule.pattern}
                        </div>
                      </td>
                      <td className="py-2.5 text-[12px]">{categoryLabel(rule.category)}</td>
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
                          {rule.action === "block" ? "拦截" : "记录"}
                        </span>
                      </td>
                      <td className="py-2.5">
                        <StatusDot on={rule.enabled} label={rule.enabled ? "启用" : "停用"} />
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
              {ruleDialog.editing ? `编辑规则 #${ruleDialog.editing.rule_id}` : "新建 SecRule"}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label className="text-[12px] text-muted-foreground">
              SecRule 定义（保存前将经过引擎语法校验）
            </Label>
            <Textarea
              value={secRuleText}
              onChange={(e) => setSecRuleText(e.target.value)}
              placeholder={RULE_PLACEHOLDER}
              rows={5}
              className="border-input bg-raised font-mono text-[12px] leading-relaxed"
            />
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              支持变量 ARGS / REQUEST_URI / REQUEST_HEADERS:Name / REQUEST_BODY / REMOTE_ADDR
              等；操作符 @rx、@pm、@contains、@detectSQLi、@detectXSS 等；动作 id、phase、deny /
              pass、msg、severity、tag、t:lowercase、t:urlDecode 等。
            </p>
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setRuleDialog({ open: false, editing: null })}
            >
              取消
            </Button>
            <Button
              size="sm"
              onClick={saveRule}
              disabled={saving}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              {saving ? "校验保存中…" : "校验并保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认 */}
      <AlertDialog open={!!deleting} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">
              删除规则 #{deleting?.rule_id}？
            </AlertDialogTitle>
            <AlertDialogDescription className="text-[12.5px] text-muted-foreground">
              「{deleting?.name}」将被永久删除，删除后引擎立即不再对该请求特征拦截。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="border-border bg-transparent">取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={removeRule}
              className="bg-destructive text-white hover:bg-destructive/85"
            >
              确认删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 克隆版本 */}
      <Dialog open={cloneOpen} onOpenChange={setCloneOpen}>
        <DialogContent className="border-border bg-card sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[15px]">克隆规则集为新版本</DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label className="text-[12px] text-muted-foreground">
              新版本号（留空自动递增修订号）
            </Label>
            <Input
              value={cloneVersion}
              onChange={(e) => setCloneVersion(e.target.value)}
              placeholder={`例如 ${activeSet?.version ?? "1.0.0"} → 1.1.0`}
              className="border-input bg-raised font-mono text-[13px]"
            />
            <p className="text-[11px] text-muted-foreground">
              将复制「{activeSet?.name} v{activeSet?.version}」全部 {activeSet?.rule_count} 条规则，新版本以草稿态创建。
            </p>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloneOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              onClick={cloneSet}
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
            >
              确认克隆
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AiGenerateDialog
        open={aiOpen}
        onOpenChange={setAiOpen}
        ruleSetId={activeSetId}
        onSaved={() => {
          loadRules();
          loadSets();
        }}
      />
      <RuleTestDialog open={testOpen} onOpenChange={setTestOpen} />
    </div>
  );
}

/* ---------------- AI 生成规则弹窗 ---------------- */

interface Candidate {
  sec_rule: string;
  explanation: string;
  valid: boolean;
  error: string | null;
}

function AiGenerateDialog({
  open,
  onOpenChange,
  ruleSetId,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  ruleSetId: string | null;
  onSaved: () => void;
}) {
  const [description, setDescription] = useState("");
  const [intel, setIntel] = useState("");
  const [generating, setGenerating] = useState(false);
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [savedIdx, setSavedIdx] = useState<Set<number>>(new Set());

  async function generate() {
    if (!description.trim()) {
      toast.error("请描述需要防护的威胁场景");
      return;
    }
    setGenerating(true);
    setCandidates([]);
    setSavedIdx(new Set());
    try {
      const res = await fetch("/api/ai/generate-rule", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ description, threat_intel: intel || undefined, count: 3 }),
      });
      const json = (await res.json()) as ApiJson<{ candidates: Candidate[] }>;
      if (!json.success || !json.data) throw new Error(json.error ?? "生成失败");
      setCandidates(json.data.candidates);
      if (json.data.candidates.every((c) => !c.valid)) {
        toast.warning("生成的规则未通过语法校验，可调整后重试");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成失败");
    } finally {
      setGenerating(false);
    }
  }

  async function adopt(c: Candidate, idx: number) {
    if (!ruleSetId) {
      toast.error("请先选择一个规则集");
      return;
    }
    const res = await fetch("/api/rules", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rule_set_id: ruleSetId, sec_rule: c.sec_rule, enabled: false }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success("已采纳并入库（默认停用，确认后请手动启用）");
      setSavedIdx(new Set(savedIdx).add(idx));
      onSaved();
    } else {
      toast.error(json.error ?? "入库失败");
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto border-border bg-card sm:max-w-[720px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-[15px]">
            <Sparkles className="h-4 w-4 text-phosphor" />
            AI 规则生成
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">威胁场景描述</Label>
            <Textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="例如：拦截针对登录接口的 SQL 注入，特别是时间盲注 sleep() 和 benchmark()；或：封禁包含 log4j jndi 载荷的请求头"
              rows={3}
              className="border-input bg-raised text-[13px]"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">
              威胁情报 / 攻击样本（可选，粘贴 Payload 或 IOC）
            </Label>
            <Textarea
              value={intel}
              onChange={(e) => setIntel(e.target.value)}
              placeholder="例如：GET /search?q=1%27%20AND%20SLEEP(5)--%20  UA: sqlmap/1.7"
              rows={2}
              className="border-input bg-raised font-mono text-[12px]"
            />
          </div>
          <Button
            onClick={generate}
            disabled={generating}
            size="sm"
            className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
          >
            <Sparkles className="mr-1 h-3.5 w-3.5" />
            {generating ? "AI 生成中…" : "生成候选规则"}
          </Button>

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
                          <CheckCircle2 className="h-3.5 w-3.5" /> 语法校验通过
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-destructive">
                          <XCircle className="h-3.5 w-3.5" /> {c.error ?? "校验失败"}
                        </span>
                      )}
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!c.valid || savedIdx.has(idx)}
                      onClick={() => adopt(c, idx)}
                      className="h-7 border-phosphor/40 bg-transparent text-[11.5px] text-phosphor hover:bg-phosphor/10"
                    >
                      {savedIdx.has(idx) ? "已采纳" : "采纳入库"}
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
      const json = (await res.json()) as ApiJson<{
        blocked: boolean;
        matches: Array<{
          ruleId: number;
          variable: string;
          value: string;
          msg: string;
          action: string;
        }>;
      }>;
      if (!json.success || !json.data) throw new Error(json.error ?? "调试失败");
      setResult(json.data);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : "调试失败");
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
            规则调试沙箱
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">SecRule（可多条）</Label>
            <Textarea
              value={secRule}
              onChange={(e) => setSecRule(e.target.value)}
              rows={3}
              className="border-input bg-raised font-mono text-[12px]"
            />
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-6">
            <div className="space-y-1.5 sm:col-span-1">
              <Label className="text-[12px] text-muted-foreground">方法</Label>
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
              <Label className="text-[12px] text-muted-foreground">请求 URI</Label>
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
              <Label className="text-[12px] text-muted-foreground">请求体</Label>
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
            {testing ? "评估中…" : "执行评估"}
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
                  <span className="text-destructive">判定：拦截（403）</span>
                ) : result.matches.length > 0 ? (
                  <span className="text-[#fbbf24]">判定：命中但仅记录</span>
                ) : (
                  <span className="text-phosphor">判定：放行（未命中）</span>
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
