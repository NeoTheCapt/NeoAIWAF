"use client";

import { useState } from "react";
import { RotateCcw } from "lucide-react";
import { toast } from "sonner";

import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
interface Props {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  settings: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  setSettings: (fn: (prev: any) => any) => void;
  saveKey: (key: string, value: unknown) => Promise<boolean>;
}

export function CustomPagesCard({ settings, setSettings, saveKey }: Props) {
  const { t } = useI18n();
  const [preview, setPreview] = useState<string | null>(null);

  const blockHtml = String(settings.block_page_html ?? "");
  const maintenanceHtml = String(settings.maintenance_page_html ?? "");

  async function handleReset(key: string) {
    const ok = await saveKey(key, "");
    if (ok) toast.success(t.settings.customPageReset);
  }

  async function handleSave(key: string, value: string) {
    const ok = await saveKey(key, value);
    if (ok) toast.success(t.settings.saved);
  }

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
                onClick={() => handleReset("block_page_html")}
              >
                <RotateCcw className="mr-1 h-3 w-3" />
                {t.settings.customPageReset}
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">{t.settings.blockPageDesc}</p>
          <Textarea
            value={blockHtml}
            onChange={(e) =>
              setSettings((prev) => ({ ...prev, block_page_html: e.target.value }))
            }
            placeholder={t.settings.customPagePlaceholder}
            className="min-h-[120px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-[11px]"
              onClick={() => handleSave("block_page_html", blockHtml)}
            >
              {t.settings.customPageSave}
            </Button>
          </div>
          {preview === "block" && (
            <div className="rounded border border-border bg-raised p-2">
              <iframe
                srcDoc={blockHtml || "<p style='color:#888'>Empty template</p>"}
                sandbox=""
                className="h-[300px] w-full rounded bg-white"
                title="Block page preview"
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
                onClick={() => handleReset("maintenance_page_html")}
              >
                <RotateCcw className="mr-1 h-3 w-3" />
                {t.settings.customPageReset}
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">{t.settings.maintenancePageDesc}</p>
          <Textarea
            value={maintenanceHtml}
            onChange={(e) =>
              setSettings((prev) => ({ ...prev, maintenance_page_html: e.target.value }))
            }
            placeholder={t.settings.customPagePlaceholder}
            className="min-h-[120px] border-input bg-raised font-mono text-[11.5px] leading-relaxed"
          />
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-[11px]"
              onClick={() => handleSave("maintenance_page_html", maintenanceHtml)}
            >
              {t.settings.customPageSave}
            </Button>
          </div>
          {preview === "maintenance" && (
            <div className="rounded border border-border bg-raised p-2">
              <iframe
                srcDoc={maintenanceHtml || "<p style='color:#888'>Empty template</p>"}
                sandbox=""
                className="h-[300px] w-full rounded bg-white"
                title="Maintenance page preview"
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
