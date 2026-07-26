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
import { GeoipCard } from "./geoip-card";
import { CustomPagesCard } from "./custom-pages-card";
import { AiParamsCard } from "./ai-params-card";
import { useI18n } from "@/lib/i18n";

interface SettingsState {
  engine_mode: string;
  paranoia_level: number;
  anomaly_threshold: number;
  ai_audit_enabled: boolean;
  log_retention_days: number;
  chat_retention_days: number;
  [key: string]: unknown;
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export default function SettingsPage() {
  const { t } = useI18n();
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
        chat_retention_days: Number(s.chat_retention_days ?? 7),
      });
    } else {
      toast.error(json.error ?? t.settings.loadFailed);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
      toast.error(json.error ?? t.settings.saveFailed);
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
      saveKey("chat_retention_days", settings.chat_retention_days),
    ]);
    setSaving(false);
    if (results.every(Boolean)) toast.success(t.settings.saved);
  }

  if (!settings) {
    return (
      <div>
        <PageHeader title={t.settings.title} description={t.settings.description} />
        <Skeleton className="h-96 w-full bg-muted/40" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader title={t.settings.title} description={t.settings.description}>
        <Button
          onClick={saveAll}
          disabled={saving}
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Save className="mr-1 h-3.5 w-3.5" />
          {saving ? t.settings.saving : t.settings.saveAll}
        </Button>
      </PageHeader>

      <div className="grid max-w-3xl grid-cols-1 gap-4">
        <LLMConfigsCard />

        <Card className="border-border bg-card">
          <CardHeader>
            <CardTitle className="text-[14px]">{t.settings.engineTitle}</CardTitle>
            <CardDescription className="text-[12px]">
              {t.settings.engineDesc}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.engineMode}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.engineModeDesc}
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
                  <SelectItem value="on">{t.settings.modeOn}</SelectItem>
                  <SelectItem value="detection">{t.settings.modeDetection}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.plTitle}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.plDesc}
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
                  <SelectItem value="1">{t.settings.pl1}</SelectItem>
                  <SelectItem value="2">{t.settings.pl2}</SelectItem>
                  <SelectItem value="3">{t.settings.pl3}</SelectItem>
                  <SelectItem value="4">{t.settings.pl4}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.thresholdTitle}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.thresholdDesc}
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
            <CardTitle className="text-[14px]">{t.settings.aiDataTitle}</CardTitle>
            <CardDescription className="text-[12px]">
              {t.settings.aiDataDesc}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.aiToggleTitle}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.aiToggleDesc}
                </p>
              </div>
              <Switch
                checked={settings.ai_audit_enabled}
                onCheckedChange={(v) => setSettings({ ...settings, ai_audit_enabled: v })}
              />
            </div>

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.retentionTitle}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.retentionDesc}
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

            <div className="flex items-center justify-between gap-4">
              <div>
                <Label className="text-[13px]">{t.settings.chatRetentionTitle}</Label>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {t.settings.chatRetentionDesc}
                </p>
              </div>
              <Input
                type="number"
                min={0}
                max={365}
                value={settings.chat_retention_days}
                onChange={(e) =>
                  setSettings({ ...settings, chat_retention_days: Number(e.target.value) })
                }
                className="h-8 w-44 border-input bg-raised font-mono text-[12.5px]"
              />
            </div>
          </CardContent>
        </Card>

        {/* GeoIP */}
        <GeoipCard />

        {/* AI 参数 */}
        <AiParamsCard settings={settings} setSettings={setSettings} saveKey={saveKey} />

        {/* 自定义页面 */}
        <CustomPagesCard settings={settings} setSettings={setSettings} saveKey={saveKey} />
      </div>
    </div>
  );
}
