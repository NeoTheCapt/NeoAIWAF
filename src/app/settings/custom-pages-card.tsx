"use client";

import { useState } from "react";
import { RotateCcw } from "lucide-react";
import type { SettingsForm } from "@/lib/waf/settings-form";

import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

type PageKey = "block_page_html" | "maintenance_page_html";
interface Props {
  settings: SettingsForm;
  update: (patch: Partial<SettingsForm>) => void;
  saving: boolean;
  onSave: (key: PageKey, reset?: boolean) => void;
}

export function CustomPagesCard({ settings, update, saving, onSave }: Props) {
  const { t } = useI18n();
  const [preview, setPreview] = useState<string | null>(null);
  const { block_page_html: blockHtml, maintenance_page_html: maintenanceHtml } = settings;

  return (
    <Card className="border-border bg-card">
      <CardHeader>
        <CardTitle className="text-[14px]">{t.settings.customPagesTitle}</CardTitle>
        <CardDescription className="text-[12px]">
          {t.settings.customPagesDesc}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {/* Block Page */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <Label className="text-[13px]">{t.settings.blockPageTitle}</Label>
            <div className="flex items-center gap-2">
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-[11px]"
                onClick={() => setPreview(preview === "block" ? null : "block")}
              >
                {preview === "block" ? t.settings.customPageHidePreview : t.settings.customPagePreview}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-[11px]"
                disabled={saving}
                onClick={() => onSave("block_page_html", true)}
              >
                <RotateCcw className="mr-1 h-3 w-3" />
                {t.settings.customPageReset}
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">{t.settings.blockPageDesc}</p>
          <Textarea
            value={blockHtml}
            disabled={saving}
            onChange={(e) => update({ block_page_html: e.target.value })}
            placeholder={t.settings.customPagePlaceholder}
            className="min-h-[120px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-[11px]"
              disabled={saving}
              onClick={() => onSave("block_page_html")}
            >
              {t.settings.customPageSave}
            </Button>
          </div>
          {preview === "block" && (
            <div className="rounded border border-border bg-raised p-2">
              <iframe
                srcDoc={blockHtml}
                sandbox=""
                className="h-[300px] w-full rounded bg-white"
                title={t.settings.blockPageTitle}
              />
            </div>
          )}
        </div>

        {/* Maintenance Page */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <Label className="text-[13px]">{t.settings.maintenancePageTitle}</Label>
            <div className="flex items-center gap-2">
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-[11px]"
                onClick={() => setPreview(preview === "maintenance" ? null : "maintenance")}
              >
                {preview === "maintenance" ? t.settings.customPageHidePreview : t.settings.customPagePreview}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-[11px]"
                disabled={saving}
                onClick={() => onSave("maintenance_page_html", true)}
              >
                <RotateCcw className="mr-1 h-3 w-3" />
                {t.settings.customPageReset}
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">{t.settings.maintenancePageDesc}</p>
          <Textarea
            value={maintenanceHtml}
            disabled={saving}
            onChange={(e) => update({ maintenance_page_html: e.target.value })}
            placeholder={t.settings.customPagePlaceholder}
            className="min-h-[120px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-[11px]"
              disabled={saving}
              onClick={() => onSave("maintenance_page_html")}
            >
              {t.settings.customPageSave}
            </Button>
          </div>
          {preview === "maintenance" && (
            <div className="rounded border border-border bg-raised p-2">
              <iframe
                srcDoc={maintenanceHtml}
                sandbox=""
                className="h-[300px] w-full rounded bg-white"
                title={t.settings.maintenancePageTitle}
              />
            </div>
          )}
        </div>

        <div className="rounded border border-border bg-raised/50 p-3">
          <p className="text-[11px] text-muted-foreground">{t.settings.customPageVars}</p>
        </div>
      </CardContent>
    </Card>
  );
}
