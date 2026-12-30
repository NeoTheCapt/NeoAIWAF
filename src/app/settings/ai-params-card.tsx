"use client";

import type { SettingsForm } from "@/lib/waf/settings-form";

import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

interface Props {
  settings: SettingsForm;
  update: (patch: Partial<SettingsForm>) => void;
  saving: boolean;
  dirty: boolean;
  onSave: () => void;
}

export function AiParamsCard({ settings, update, saving, dirty, onSave }: Props) {
  const { t } = useI18n();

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
              value={settings.ai_max_tool_rounds}
              onChange={(e) => update({ ai_max_tool_rounds: Number(e.target.value) })}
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
              value={settings.ai_max_tokens}
              onChange={(e) => update({ ai_max_tokens: Number(e.target.value) })}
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
              value={settings.ai_temperature}
              onChange={(e) => update({ ai_temperature: Number(e.target.value) })}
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
              value={settings.ai_context_messages}
              onChange={(e) => update({ ai_context_messages: Number(e.target.value) })}
              className="h-8 border-input bg-raised font-mono text-[12.5px]"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <Label className="text-[12px]">{t.settings.aiSystemPrompt}</Label>
          <p className="text-[11px] text-muted-foreground">{t.settings.aiSystemPromptDesc}</p>
          <Textarea
            value={settings.ai_system_prompt}
            onChange={(e) => update({ ai_system_prompt: e.target.value })}
            placeholder={t.settings.aiSystemPromptPlaceholder}
            className="min-h-[100px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
        </div>

        <div className="flex justify-end">
          <Button
            size="sm"
            onClick={onSave}
            disabled={saving || !dirty}
            className="h-8 text-[12px]"
          >
            {saving ? t.settings.saving : t.common.save}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
