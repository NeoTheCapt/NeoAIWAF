"use client";

import { useEffect, useState } from "react";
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
import { useAuth } from "@/lib/auth/client";
import { aiKeys, readForm, type SettingsForm, type SettingKey } from "@/lib/waf/settings-form";
import { useI18n } from "@/lib/i18n";

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export default function SettingsPage() {
  const { t } = useI18n();
  const { profile } = useAuth();
  const isAdmin = profile && profile.role === "admin";
  const [settings, setSettings] = useState<SettingsForm | null>(null);
  const [saved, setSaved] = useState<SettingsForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      setFailed(false);
      try {
        const res = await fetch("/api/settings", { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<{ settings: Record<string, unknown> }>;
        if (signal.aborted) return;
        if (!res.ok || !json.success || !json.data) {
          setFailed(true);
          return;
        }
        const initial = readForm(json.data.settings);
        setSaved(initial);
        setSettings(initial);
      } catch {
        if (!signal.aborted) setFailed(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [attempt]);

  const changed = settings && saved
    ? (Object.keys(settings) as SettingKey[]).filter(key => settings[key] !== saved[key])
    : [];

  async function save(keys: readonly SettingKey[], reset = false) {
    if (!settings || !saved || saving) return;
    const selected = reset ? keys : keys.filter(key => changed.includes(key));
    if (!selected.length) return;
    const changes = Object.fromEntries(selected.map(key => [key, reset ? "" : settings[key]]));
    setSaving(true);
    try {
      const res = await fetch("/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ changes }),
      });
      const json = (await res.json()) as ApiJson<unknown>;
      if (!res.ok || !json.success) return toast.error(json.error ?? t.settings.saveFailed);
      setSaved({ ...saved, ...changes });
      if (reset) setSettings(prev => prev && { ...prev, ...changes });
      toast.success(reset ? t.settings.customPageReset : t.settings.saved);
    } catch {
      toast.error(t.settings.saveFailed);
    } finally {
      setSaving(false);
    }
  }

  if (!settings) {
    return (
      <div>
        <PageHeader title={t.settings.title} description={t.settings.description} />
        {failed ? (
          <div role="alert" className="flex items-center gap-2">
            {t.settings.loadFailed}
            <Button variant="outline" onClick={() => setAttempt(n => n + 1)}>{t.common.retry}</Button>
          </div>
        ) : <Skeleton className="h-96 w-full bg-muted/40" />}
      </div>
    );
  }

  return (
    <div>
      <PageHeader title={t.settings.title} description={t.settings.description}>
        <Button
          onClick={() => save(changed)}
          disabled={saving || !changed.length}
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Save className="mr-1 h-3.5 w-3.5" />
          {saving ? t.settings.saving : t.settings.saveAll}
        </Button>
      </PageHeader>

      <div className="grid max-w-3xl grid-cols-1 gap-4">
        {isAdmin && <LLMConfigsCard />}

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
                  {settings.engine_mode === "off" && <SelectItem value="off">{t.dashboard.engineOff}</SelectItem>}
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
        {isAdmin && <GeoipCard />}

        {isAdmin && (
          <>
            <AiParamsCard
              settings={settings}
              update={patch => setSettings(prev => prev && { ...prev, ...patch })}
              saving={saving}
              dirty={aiKeys.some(key => changed.includes(key))}
              onSave={() => save(aiKeys)}
            />
            <CustomPagesCard
              settings={settings}
              update={patch => setSettings(prev => prev && { ...prev, ...patch })}
              saving={saving}
              onSave={(key, reset) => save([key], reset)}
            />
          </>
        )}
      </div>
    </div>
  );
}
