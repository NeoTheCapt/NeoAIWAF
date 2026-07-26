"use client";

import { useState } from "react";
import { toast } from "sonner";

import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

interface Props {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  settings: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  setSettings: (fn: (prev: any) => any) => void;
  saveKey: (key: string, value: unknown) => Promise<boolean>;
}

export function AiParamsCard({ settings, setSettings, saveKey }: Props) {
  const { t } = useI18n();
  const [saving, setSaving] = useState(false);

  // fallback 与 store.ts DEFAULT_SETTINGS 保持一致
  const maxToolRounds = Number(settings.ai_max_tool_rounds ?? 8);
  const maxTokens = Number(settings.ai_max_tokens ?? 4096);
  const temperature = Number(settings.ai_temperature ?? 0.3);
  const contextMessages = Number(settings.ai_context_messages ?? 30);
  const systemPrompt = String(settings.ai_system_prompt ?? "");

  async function handleSave() {
    setSaving(true);
    const results = await Promise.all([
      saveKey("ai_max_tool_rounds", maxToolRounds),
      saveKey("ai_max_tokens", maxTokens),
      saveKey("ai_temperature", temperature),
      saveKey("ai_context_messages", contextMessages),
      saveKey("ai_system_prompt", systemPrompt),
    ]);
    setSaving(false);
    if (results.every(Boolean)) toast.success(t.settings.saved);
    else toast.error(t.settings.saveFailed);
  }

  const update = (key: string, value: unknown) =>
    setSettings((prev) => ({ ...prev, [key]: value }));

  return (
    <Card className="border-border bg-card">
      <CardHeader>
        <CardTitle className="text-[14px]">{t.settings.aiParamsTitle}</CardTitle>
        <CardDescription className="text-[12px]">
          {t.settings.aiParamsDesc}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label className="text-[12px]">{t.settings.aiMaxToolRounds}</Label>
            <p className="text-[11px] text-muted-foreground">{t.settings.aiMaxToolRoundsDesc}</p>
            <Input
              type="number"
              min={1}
              max={20}
              value={maxToolRounds}
              onChange={(e) => update("ai_max_tool_rounds", Number(e.target.value))}
              className="h-8 border-input bg-raised font-mono text-[12.5px]"
            />
          </div>

          <div className="space-y-1.5">
            <Label className="text-[12px]">{t.settings.aiMaxTokens}</Label>
            <p className="text-[11px] text-muted-foreground">{t.settings.aiMaxTokensDesc}</p>
            <Input
              type="number"
              min={256}
              max={128000}
              step={256}
              value={maxTokens}
              onChange={(e) => update("ai_max_tokens", Number(e.target.value))}
              className="h-8 border-input bg-raised font-mono text-[12.5px]"
            />
          </div>

          <div className="space-y-1.5">
            <Label className="text-[12px]">{t.settings.aiTemperature}</Label>
            <p className="text-[11px] text-muted-foreground">{t.settings.aiTemperatureDesc}</p>
            <Input
              type="number"
              min={0}
              max={2}
              step={0.1}
              value={temperature}
              onChange={(e) => update("ai_temperature", Number(e.target.value))}
              className="h-8 border-input bg-raised font-mono text-[12.5px]"
            />
          </div>

          <div className="space-y-1.5">
            <Label className="text-[12px]">{t.settings.aiContextMessages}</Label>
            <p className="text-[11px] text-muted-foreground">{t.settings.aiContextMessagesDesc}</p>
            <Input
              type="number"
              min={5}
              max={200}
              value={contextMessages}
              onChange={(e) => update("ai_context_messages", Number(e.target.value))}
              className="h-8 border-input bg-raised font-mono text-[12.5px]"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <Label className="text-[12px]">{t.settings.aiSystemPrompt}</Label>
          <p className="text-[11px] text-muted-foreground">{t.settings.aiSystemPromptDesc}</p>
          <Textarea
            value={systemPrompt}
            onChange={(e) => update("ai_system_prompt", e.target.value)}
            placeholder={t.settings.aiSystemPromptPlaceholder}
            className="min-h-[100px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
        </div>

        <div className="flex justify-end">
          <Button
            size="sm"
            onClick={handleSave}
            disabled={saving}
            className="h-8 text-[12px]"
          >
            {saving ? t.settings.saving : t.common.save}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
