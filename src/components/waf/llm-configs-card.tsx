"use client";

// AI 模型配置卡片：多 Provider（OpenAI 兼容 / Anthropic）管理、连接测试、默认切换

import { useCallback, useEffect, useRef, useState } from "react";
import { Cable, Loader2, Pencil, Plus, Star, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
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
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/lib/i18n";

interface LLMConfig {
  id: string;
  name: string;
  provider: "openai-compatible" | "anthropic";
  base_url: string | null;
  model: string | null;
  temperature: number | null;
  max_tokens: number | null;
  reasoning_effort: string | null;
  is_default: boolean;
  enabled: boolean;
  has_api_key: boolean;
  api_key_masked: string | null;
}

/** OpenAI 推理模型档位（子集随模型而定）；空 = 不发送，用模型默认 */
const REASONING_EFFORT_OPTIONS = ["none", "minimal", "low", "medium", "high", "xhigh"] as const;

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

/** 常见接口预设：一键填充地址与示例模型 */
const PRESETS: { label: string; provider: "openai-compatible" | "anthropic"; baseUrl: string; model: string }[] = [
  { label: "OpenAI", provider: "openai-compatible", baseUrl: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  { label: "DeepSeek", provider: "openai-compatible", baseUrl: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  { label: "Kimi (Moonshot)", provider: "openai-compatible", baseUrl: "https://api.moonshot.cn/v1", model: "kimi-k2-0905-preview" },
  { label: "智谱 GLM", provider: "openai-compatible", baseUrl: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4.5-flash" },
  { label: "通义千问", provider: "openai-compatible", baseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-plus" },
  { label: "豆包 (火山方舟)", provider: "openai-compatible", baseUrl: "https://ark.cn-beijing.volces.com/api/v3", model: "doubao-seed-1-6-250615" },
  { label: "Anthropic Claude", provider: "anthropic", baseUrl: "https://api.anthropic.com", model: "claude-sonnet-4-20250514" },
  { label: "Ollama (本地)", provider: "openai-compatible", baseUrl: "http://localhost:11434/v1", model: "qwen3:8b" },
];

interface FormState {
  id?: string;
  name: string;
  provider: "openai-compatible" | "anthropic";
  base_url: string;
  api_key: string;
  model: string;
  temperature: string;
  max_tokens: string;
  reasoning_effort: string;
  extra_params: string;
  is_default: boolean;
}

const EMPTY_FORM: FormState = {
  name: "",
  provider: "openai-compatible",
  base_url: "",
  api_key: "",
  model: "",
  // 留空 = 继承「AI 助手参数」中的全局默认值；填写则对该模型单独覆盖
  temperature: "",
  max_tokens: "",
  // 留空 = 不发送 reasoning_effort，使用模型自身默认档
  reasoning_effort: "",
  extra_params: "",
  is_default: false,
};

export function LLMConfigsCard() {
  const { t } = useI18n();
  const [configs, setConfigs] = useState<LLMConfig[] | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);

  const [loadFailed, setLoadFailed] = useState(false);
  const latestLoad = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    latestLoad.current?.abort();
    const controller = new AbortController();
    latestLoad.current = controller;
    const { signal } = controller;
    setLoadFailed(false);
    try {
      const res = await fetch("/api/llm-configs", { cache: "no-store", signal });
      const json = (await res.json()) as ApiJson<LLMConfig[]>;
      if (signal.aborted) return;
      if (!res.ok || !json.success || !json.data) {
        setLoadFailed(true);
        return;
      }
      setConfigs(json.data);
    } catch {
      if (!signal.aborted) setLoadFailed(true);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => latestLoad.current?.abort();
  }, [load]);

  async function mutate(path: string, method: string, fallback: string, payload?: object) {
    try {
      const res = await fetch(`/api/llm-configs${path}`, {
        method,
        headers: payload ? { "content-type": "application/json" } : undefined,
        body: JSON.stringify(payload),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (res.ok && json.success) {
        void load();
        return true;
      }
      toast.error(json.error ?? fallback);
    } catch {
      toast.error(fallback);
    }
    return false;
  }

  function openCreate() {
    setForm(EMPTY_FORM);
    setDialogOpen(true);
  }

  function openEdit(cfg: LLMConfig) {
    setForm({
      id: cfg.id,
      name: cfg.name,
      provider: cfg.provider,
      base_url: cfg.base_url ?? "",
      api_key: "",
      model: cfg.model ?? "",
      temperature: cfg.temperature !== null ? String(cfg.temperature) : "",
      max_tokens: cfg.max_tokens !== null ? String(cfg.max_tokens) : "",
      reasoning_effort: cfg.reasoning_effort ?? "",
      extra_params: "",
      is_default: cfg.is_default,
    });
    setDialogOpen(true);
  }

  function applyPreset(label: string) {
    const preset = PRESETS.find((p) => p.label === label);
    if (!preset) return;
    setForm((f) => ({ ...f, provider: preset.provider, base_url: preset.baseUrl, model: preset.model }));
  }

  async function save() {
    if (!form.name.trim()) return toast.error(t.llm.nameRequired);
    if (!form.base_url.trim()) return toast.error(t.llm.baseUrlRequired);
    if (!form.model.trim()) return toast.error(t.llm.modelRequired);
    let extraParams: Record<string, unknown> | undefined;
    if (form.extra_params.trim()) {
      try {
        const parsed = JSON.parse(form.extra_params);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return toast.error(t.llm.extraInvalid);
        extraParams = parsed;
      } catch {
        return toast.error(t.llm.extraInvalid);
      }
    }
    setSaving(true);
    const payload: Record<string, unknown> = {
      name: form.name.trim(),
      provider: form.provider,
      base_url: form.base_url.trim(),
      model: form.model.trim(),
      temperature: form.temperature.trim() ? Number(form.temperature) : null,
      max_tokens: form.max_tokens.trim() ? Number(form.max_tokens) : null,
      reasoning_effort: form.reasoning_effort || null,
      extra_params: extraParams,
      is_default: form.is_default,
    };
    if (form.api_key.trim()) payload.api_key = form.api_key.trim();
    try {
      const saved = await mutate(form.id ? `/${form.id}` : "", form.id ? "PATCH" : "POST", t.llm.saveFailed, payload);
      if (!saved) return;
      toast.success(form.id ? t.llm.updated : t.llm.created);
      setDialogOpen(false);
    } finally {
      setSaving(false);
    }
  }

  async function remove(id: string) {
    if (await mutate(`/${id}`, "DELETE", t.llm.deleteFailed)) toast.success(t.llm.deleted);
  }

  async function setDefault(id: string) {
    if (await mutate(`/${id}?action=default`, "POST", t.llm.setFailed)) toast.success(t.llm.defaultSwitched);
  }

  async function toggleEnabled(cfg: LLMConfig) {
    await mutate(`/${cfg.id}`, "PATCH", t.llm.opFailed, { enabled: !cfg.enabled });
  }

  async function test(cfg: LLMConfig) {
    setTestingId(cfg.id);
    try {
      const res = await fetch(`/api/llm-configs/${cfg.id}?action=test`, { method: "POST" });
      const json = (await res.json()) as ApiJson<{ ok: boolean; latencyMs: number; reply?: string; error?: string }>;
      if (json.success && json.data?.ok) {
        toast.success(t.llm.testOk.replace("{ms}", String(json.data.latencyMs)), {
          description: json.data.reply ? t.llm.testReply.replace("{reply}", json.data.reply) : undefined,
        });
      } else {
        toast.error(t.llm.testFail, { description: json.data?.error ?? json.error ?? t.llm.unknownError });
      }
    } catch {
      toast.error(t.llm.testFail);
    } finally {
      setTestingId(null);
    }
  }

  return (
    <Card className="border-border bg-card">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 space-y-0">
        <div className="min-w-0 flex-1 basis-52">
          <CardTitle className="text-[14px]">{t.llm.title}</CardTitle>
          <CardDescription className="text-[12px]">
            {t.llm.description}
          </CardDescription>
        </div>
        <Button size="sm" variant="outline" className="border-border" onClick={openCreate}>
          <Plus className="mr-1 h-3.5 w-3.5" />
          {t.llm.add}
        </Button>
      </CardHeader>
      <CardContent className="space-y-2">
        {loadFailed && (
          <div role="alert" className="flex items-center gap-2 text-sm">
            {t.llm.loadFailed}
            <Button variant="outline" size="sm" onClick={load}>{t.common.retry}</Button>
          </div>
        )}
        {!loadFailed && configs === null && <p className="text-[12px] text-muted-foreground">{t.common.loading}</p>}
        {configs !== null && configs.length === 0 && (
          <p className="border border-dashed border-border px-3 py-4 text-center text-[12px] text-muted-foreground">
            {t.llm.empty}
          </p>
        )}
        {(configs ?? []).map((cfg) => (
          <div
            key={cfg.id}
            className="flex flex-wrap items-center gap-x-3 gap-y-2 border border-border/70 bg-raised/40 px-3 py-2.5"
          >
            <div className="min-w-0 flex-1 basis-52">
              <div className="flex items-center gap-2">
                <span className="truncate text-[13px] font-medium text-foreground">{cfg.name}</span>
                <Badge variant="outline" className="border-phosphor/40 font-mono text-[10px] text-phosphor">
                  {cfg.provider === "anthropic" ? "ANTHROPIC" : "OPENAI"}
                </Badge>
                {cfg.is_default && (
                  <Badge className="bg-phosphor/15 font-mono text-[10px] text-phosphor hover:bg-phosphor/15">
                    {t.llm.defaultBadge}
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 truncate font-mono text-[11.5px] text-muted-foreground">
                {cfg.model} · {cfg.base_url}
                {cfg.has_api_key
                  ? t.llm.keyMasked.replace("{masked}", cfg.api_key_masked ?? "")
                  : t.llm.keyUnset}
              </p>
            </div>
            <Switch checked={cfg.enabled} onCheckedChange={() => toggleEnabled(cfg)} aria-label={t.llm.switchAria} />
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-[12px] text-muted-foreground hover:text-foreground"
              disabled={testingId !== null}
              onClick={() => test(cfg)}
            >
              {testingId === cfg.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Cable className="h-3.5 w-3.5" />}
              <span className="ml-1">{t.llm.test}</span>
            </Button>
            {!cfg.is_default && (
              <Button
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-[12px] text-muted-foreground hover:text-phosphor"
                onClick={() => setDefault(cfg.id)}
              >
                <Star className="h-3.5 w-3.5" />
                <span className="ml-1">{t.llm.setDefault}</span>
              </Button>
            )}
            <Button size="icon" variant="ghost" className="h-7 w-7 text-muted-foreground hover:text-foreground" onClick={() => openEdit(cfg)}>
              <Pencil className="h-3.5 w-3.5" />
            </Button>
            <Button size="icon" variant="ghost" className="h-7 w-7 text-muted-foreground hover:text-destructive" onClick={() => remove(cfg.id)}>
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ))}
      </CardContent>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="border-border bg-card sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="text-[15px]">{form.id ? t.llm.dialogTitleEdit : t.llm.dialogTitleNew}</DialogTitle>
            <DialogDescription className="text-[12px]">
              {t.llm.dialogDesc}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3.5">
            <div className="space-y-1.5">
              <Label className="text-[12.5px]">{t.llm.presetLabel}</Label>
              <Select onValueChange={applyPreset}>
                <SelectTrigger className="h-8 border-input bg-raised text-[12.5px]">
                  <SelectValue placeholder={t.llm.presetPlaceholder} />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  {PRESETS.map((p) => (
                    <SelectItem key={p.label} value={p.label} className="text-[12.5px]">
                      {p.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">{t.llm.fieldName}</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder={t.llm.namePlaceholder}
                  className="h-8 border-input bg-raised text-[12.5px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">{t.llm.fieldProvider}</Label>
                <Select
                  value={form.provider}
                  onValueChange={(v) => setForm({ ...form, provider: v as FormState["provider"] })}
                >
                  <SelectTrigger className="h-8 border-input bg-raised text-[12.5px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="border-border bg-popover">
                    <SelectItem value="openai-compatible" className="text-[12.5px]">{t.llm.providerOpenai}</SelectItem>
                    <SelectItem value="anthropic" className="text-[12.5px]">Anthropic</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12.5px]">{t.llm.fieldBaseUrl}</Label>
              <Input
                value={form.base_url}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                placeholder="https://api.deepseek.com/v1"
                className="h-8 border-input bg-raised font-mono text-[12.5px]"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-[12.5px]">{t.llm.fieldApiKey}{form.id ? t.llm.apiKeyKeep : ""}</Label>
              <Input
                type="password"
                value={form.api_key}
                onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                placeholder="sk-..."
                className="h-8 border-input bg-raised font-mono text-[12.5px]"
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">{t.llm.fieldModel}</Label>
                <Input
                  value={form.model}
                  onChange={(e) => setForm({ ...form, model: e.target.value })}
                  placeholder="deepseek-chat"
                  className="h-8 border-input bg-raised font-mono text-[12.5px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">Temperature</Label>
                <Input
                  type="number"
                  step="0.1"
                  min="0"
                  max="2"
                  value={form.temperature}
                  onChange={(e) => setForm({ ...form, temperature: e.target.value })}
                  placeholder={t.llm.tempGlobalDefault}
                  className="h-8 border-input bg-raised font-mono text-[12.5px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">Max Tokens</Label>
                <Input
                  type="number"
                  min="1"
                  value={form.max_tokens}
                  onChange={(e) => setForm({ ...form, max_tokens: e.target.value })}
                  placeholder={t.llm.tempGlobalDefault}
                  className="h-8 border-input bg-raised font-mono text-[12.5px]"
                />
              </div>
            </div>
            {form.provider === "openai-compatible" && (
              <div className="space-y-1.5">
                <Label className="text-[12.5px]">{t.llm.fieldReasoning}</Label>
                <Select
                  value={form.reasoning_effort || "__default__"}
                  onValueChange={(v) => setForm({ ...form, reasoning_effort: v === "__default__" ? "" : v })}
                >
                  <SelectTrigger className="h-8 border-input bg-raised font-mono text-[12.5px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__default__">{t.llm.reasoningDefault}</SelectItem>
                    {REASONING_EFFORT_OPTIONS.map((opt) => (
                      <SelectItem key={opt} value={opt} className="font-mono">
                        {opt}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-[11px] text-mute">{t.llm.reasoningDesc}</p>
              </div>
            )}
            <div className="space-y-1.5">
              <Label className="text-[12.5px]">{t.llm.fieldExtra}</Label>
              <Textarea
                value={form.extra_params}
                onChange={(e) => setForm({ ...form, extra_params: e.target.value })}
                placeholder='{"top_p": 0.9, "presence_penalty": 0}'
                className="min-h-[60px] border-input bg-raised font-mono text-[12px]"
              />
            </div>
            <div className="flex items-center justify-between">
              <Label className="text-[12.5px]">{t.llm.setAsDefault}</Label>
              <Switch checked={form.is_default} onCheckedChange={(v) => setForm({ ...form, is_default: v })} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setDialogOpen(false)}>
              {t.llm.cancel}
            </Button>
            <Button
              size="sm"
              className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
              disabled={saving}
              onClick={save}
            >
              {saving ? t.llm.saving : t.llm.saveConfig}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
