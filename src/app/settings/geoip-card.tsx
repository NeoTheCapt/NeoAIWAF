"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Globe, Upload, Download, RefreshCw, CheckCircle2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/lib/i18n";

interface GeoipStatus {
  enabled: boolean;
  source: "local" | "license" | null;
  db_path: string | null;
  db_size: number | null;
  db_age_days: number | null;
  last_updated: string | null;
  error: string | null;
}

export function GeoipCard() {
  const { t } = useI18n();
  const [status, setStatus] = useState<GeoipStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [licenseKey, setLicenseKey] = useState("");
  const [downloading, setDownloading] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/settings/geoip", { cache: "no-store" });
      const json = await res.json();
      if (json.success) setStatus(json.data);
      else setStatus(null);
    } catch {
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleUpload = async () => {
    const file = fileRef.current?.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    setLoading(true);
    try {
      const res = await fetch("/api/settings/geoip", {
        method: "POST",
        headers: { "X-Geoip-Action": "upload" },
        body: fd,
      });
      const json = await res.json();
      if (json.success) {
        toast.success(t.settings.geoipUploadOk);
        loadStatus();
      } else {
        toast.error(json.error ?? t.settings.geoipUploadFail);
      }
    } catch {
      toast.error(t.settings.geoipUploadFail);
    } finally {
      setLoading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const handleDownload = async () => {
    if (!licenseKey.trim()) return;
    setDownloading(true);
    try {
      const res = await fetch("/api/settings/geoip", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Geoip-Action": "download" },
        body: JSON.stringify({ license_key: licenseKey.trim() }),
      });
      const json = await res.json();
      if (json.success) {
        toast.success(t.settings.geoipDownloadOk);
        setLicenseKey("");
        loadStatus();
      } else {
        toast.error(json.error ?? t.settings.geoipDownloadFail);
      }
    } catch {
      toast.error(t.settings.geoipDownloadFail);
    } finally {
      setDownloading(false);
    }
  };

  const handleReload = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/settings/geoip", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Geoip-Action": "reload" },
      });
      const json = await res.json();
      if (json.success) {
        toast.success(t.settings.geoipReloadOk);
        loadStatus();
      } else {
        toast.error(json.error ?? t.settings.geoipReloadFail);
      }
    } catch {
      toast.error(t.settings.geoipReloadFail);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card className="border-border bg-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-[15px]">
          <Globe className="h-4 w-4 text-accent" />
          {t.settings.geoipTitle}
        </CardTitle>
        <CardDescription className="text-[12.5px] text-muted-foreground">
          {t.settings.geoipDesc}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* 状态 */}
        <div className="rounded-md border border-border bg-raised/50 px-4 py-3">
          <div className="flex items-center gap-2">
            {status?.enabled ? (
              <CheckCircle2 className="h-4 w-4 text-accent" />
            ) : (
              <XCircle className="h-4 w-4 text-danger" />
            )}
            <span className="text-[13px] font-medium">
              {status?.enabled ? t.settings.geoipActive : t.settings.geoipInactive}
            </span>
          </div>
          {status?.enabled && (
            <div className="mt-2 space-y-1 text-[12px] text-muted-foreground">
              <div>
                {t.settings.geoipSource}:{" "}
                <span className="font-mono text-foreground">
                  {status.source === "license" ? "GeoLite2 License" : status.source === "local" ? "Local File" : "-"}
                </span>
              </div>
              {status.db_size != null && (
                <div>
                  {t.settings.geoipDbSize}:{" "}
                  <span className="font-mono text-foreground">
                    {(status.db_size / 1024 / 1024).toFixed(1)} MB
                  </span>
                </div>
              )}
              {status.db_age_days != null && (
                <div>
                  {t.settings.geoipDbAge}:{" "}
                  <span className="font-mono text-foreground">{status.db_age_days} {t.settings.geoipDays}</span>
                </div>
              )}
              {status.last_updated && (
                <div>
                  {t.settings.geoipLastUpdate}:{" "}
                  <span className="font-mono text-foreground">{status.last_updated}</span>
                </div>
              )}
            </div>
          )}
          {status?.error && (
            <div className="mt-2 text-[12px] text-danger font-mono">{status.error}</div>
          )}
        </div>

        {/* 手动上传 */}
        <div className="space-y-2">
          <Label className="text-[13px]">{t.settings.geoipUploadLabel}</Label>
          <div className="flex items-center gap-2">
            <Input
              ref={fileRef}
              type="file"
              accept=".mmdb,application/octet-stream"
              className="h-8 flex-1 border-input bg-raised text-[12.5px] file:mr-2 file:rounded file:border-0 file:bg-accent/20 file:px-2 file:py-1 file:text-[11px] file:text-accent"
            />
            <Button
              variant="outline"
              size="sm"
              onClick={handleUpload}
              disabled={loading}
              className="border-border bg-transparent text-muted-foreground hover:text-foreground"
            >
              <Upload className="mr-1 h-3.5 w-3.5" />
              {t.settings.geoipUploadBtn}
            </Button>
          </div>
          <p className="text-[11.5px] text-mute">{t.settings.geoipUploadHint}</p>
        </div>

        {/* License 下载 */}
        <div className="space-y-2">
          <Label className="text-[13px]">{t.settings.geoipLicenseLabel}</Label>
          <div className="flex items-center gap-2">
            <Input
              value={licenseKey}
              onChange={(e) => setLicenseKey(e.target.value)}
              placeholder={t.settings.geoipLicensePlaceholder}
              className="h-8 flex-1 border-input bg-raised font-mono text-[12.5px]"
            />
            <Button
              variant="outline"
              size="sm"
              onClick={handleDownload}
              disabled={downloading || !licenseKey.trim()}
              className="border-border bg-transparent text-muted-foreground hover:text-foreground"
            >
              {downloading ? <RefreshCw className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Download className="mr-1 h-3.5 w-3.5" />}
              {t.settings.geoipDownloadBtn}
            </Button>
          </div>
          <p className="text-[11.5px] text-mute">{t.settings.geoipLicenseHint}</p>
        </div>

        {/* 重载按钮 */}
        {status?.enabled && (
          <Button
            variant="outline"
            size="sm"
            onClick={handleReload}
            disabled={loading}
            className="border-border bg-transparent text-muted-foreground hover:text-foreground"
          >
            <RefreshCw className={`mr-1 h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t.settings.geoipReloadBtn}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
