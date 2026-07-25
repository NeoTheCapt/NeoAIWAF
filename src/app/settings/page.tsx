"use client";

import { useEffect, useState, useCallback } from "react";
import { Save } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { LLMConfigsCard } from "@/components/waf/llm-configs-card";

interface SettingsState {
  engine_mode: string;
  paranoia_level: number;
  anomaly_threshold: number;
  ai_audit_enabled: boolean;
  log_retention_days: number;
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export default function SettingsPage() {
  const [settings, setSettings] = useState<SettingsState | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/settings", { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ settings: Record<string, unknown> }>;
    if (json.success && json.data) {
      const s = json.data.settings;
      setSettings({
        engine_mode: String(s.engine_mode ?? "on"),
        paranoia_level: Number(s.paranoia_level ?? 1),
        anomaly_threshold: Number(s.anomaly_threshold ?? 15),
        ai_audit_enabled: Boolean(s.ai_audit_enabled ?? true),
        log_retention_days: Number(s.log_retention_days ?? 30),
      });
    } else {
      toast.error(json.error ?? "加载配置失败");
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function saveKey(key: string, value: unknown) {
    const res = await fetch("/api/settings", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key, value }),
    });
    const json = (await res.json()) as ApiJson<unknown>;
    if (!json.success) {
      toast.error(json.error ?? "保存失败");
      return false;
    }
    return true;
  }

  async function saveAll() {
    if (!settings) return;
    setSaving(true);
    const results = await Promise.all([
      saveKey("engine_mode", settings.engine_mode),
      saveKey("paranoia_level", settings.paranoia_level),
      saveKey("anomaly_threshold", settings.anomaly_threshold),
      saveKey("ai_audit_enabled", settings.ai_audit_enabled),
      saveKey("log_retention_days", settings.log_retention_days),
    ]);
    setSaving(false);
    if (results.every(Boolean)) toast.success("平台配置已保存");
  }

  if (!settings) {
    return (
      <div>
        <PageHeader title="平台设置" description="引擎工作模式、检测灵敏度与数据保留策略" />
        <Skeleton className="h-96 w-full bg-muted/40" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader title="平台设置" description="引擎工作模式、检测灵敏度与数据保留策略">
        <Button
          onClick={saveAll}
          disabled={saving}
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Save className="mr-1 h-3.5 w-3.5" />
          {saving ? "保存中…" : "保存全部"}
        </Button>
      </PageHeader>

      <div className="grid max-w-3xl grid-cols-1 gap-4">
        <LLMConfigsCard />

        <Card className="border-border bg-card">
          <CardHeader>
            <CardTitle className="text-[14px]">检测引擎</CardTitle>
            <CardDescription className="text-[12px]">
              控制 SecRule 引擎全局行为（各接入应用可单独覆盖为检测模式）
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">引擎模式</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  On = 实时拦截；DetectionOnly = 只检测记录不阻断
                </p>
              </div>
              <Select
                value={settings.engine_mode}
                onValueChange={(v) => setSettings({ ...settings, engine_mode: v })}
              >
                <SelectTrigger className="h-8 w-44 border-input bg-raised text-[12.5px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="on">On · 防护模式</SelectItem>
                  <SelectItem value="detection">DetectionOnly · 检测模式</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">严苛等级 (Paranoia Level)</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  PL1 默认推荐，等级越高检测越严格、误报越多
                </p>
              </div>
              <Select
                value={String(settings.paranoia_level)}
                onValueChange={(v) => setSettings({ ...settings, paranoia_level: Number(v) })}
              >
                <SelectTrigger className="h-8 w-44 border-input bg-raised text-[12.5px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="border-border bg-popover">
                  <SelectItem value="1">PL1 · 默认</SelectItem>
                  <SelectItem value="2">PL2 · 严格</SelectItem>
                  <SelectItem value="3">PL3 · 高强度</SelectItem>
                  <SelectItem value="4">PL4 · 偏执</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">异常评分阈值</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  单请求累计异常评分超过该值时判定为攻击（供评分模式使用）
                </p>
              </div>
              <Input
                type="number"
                min={1}
                max={100}
                value={settings.anomaly_threshold}
                onChange={(e) =>
                  setSettings({ ...settings, anomaly_threshold: Number(e.target.value) })
                }
                className="h-8 w-44 border-input bg-raised font-mono text-[12.5px]"
              />
            </div>
          </CardContent>
        </Card>

        <Card className="border-border bg-card">
          <CardHeader>
            <CardTitle className="text-[14px]">AI 与数据</CardTitle>
            <CardDescription className="text-[12px]">
              AI 增强能力开关与日志数据保留策略
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">AI 审计与规则生成</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  关闭后 AI 审计、AI 规则生成功能将不可用
                </p>
              </div>
              <Switch
                checked={settings.ai_audit_enabled}
                onCheckedChange={(v) => setSettings({ ...settings, ai_audit_enabled: v })}
              />
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">日志保留天数</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  访问与拦截日志的最长保留周期
                </p>
              </div>
              <Input
                type="number"
                min={1}
                max={365}
                value={settings.log_retention_days}
                onChange={(e) =>
                  setSettings({ ...settings, log_retention_days: Number(e.target.value) })
                }
                className="h-8 w-44 border-input bg-raised font-mono text-[12.5px]"
              />
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
