"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { Globe, Upload, Download, RefreshCw, CheckCircle2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/lib/i18n";
import { formatTime } from "@/lib/format";
import type { GeoIpStatus } from "@/lib/waf/geoip";

type Status = GeoIpStatus & { downloadConfigured: boolean };
type Action = "upload" | "download" | "reload";

async function requestStatus(init: RequestInit, fallback: string): Promise<Status> {
  const res = await fetch("/api/settings/geoip", { cache: "no-store", ...init });
  const json = await res.json().catch(() => null);
  if (!res.ok || !json?.success || !json.data) throw new Error(json?.error || fallback);
  return json.data;
}

export function GeoipCard() {
  const { t, fmt } = useI18n();
  const labels = t.settings;
  const [status, setStatus] = useState<Status | null>(null);
  const [busy, setBusy] = useState<Action | "loading" | null>("loading");
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    requestStatus({ signal }, labels.geoipLoadFail)
      .then(result => { if (!signal.aborted) setStatus(result); })
      .catch(() => { if (!signal.aborted) setStatus(null); })
      .finally(() => { if (!signal.aborted) setBusy(null); });
    return () => controller.abort();
  }, [labels.geoipLoadFail]);

  async function update(action: Action, body: FormData | Record<string, unknown> = {}) {
    if (busy) return;
    setBusy(action);
    const [success, failure] = {
      upload: [labels.geoipUploadOk, labels.geoipUploadFail],
      download: [labels.geoipDownloadOk, labels.geoipDownloadFail],
      reload: [labels.geoipReloadOk, labels.geoipReloadFail],
    }[action];
    try {
      const next = await requestStatus(body instanceof FormData ? { method: "POST", body } : {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, ...body }),
      }, failure);
      setStatus(next);
      toast.success(success);
      if (action === "upload" && fileRef.current) fileRef.current.value = "";
    } catch (err) {
      toast.error(err instanceof Error ? err.message : failure);
    } finally {
      setBusy(null);
    }
  }

  function upload() {
    const file = fileRef.current?.files?.[0];
    if (!file) return toast.error(labels.geoipFileRequired);
    if (file.size > 100 * 1024 * 1024) return toast.error(labels.geoipTooLarge);
    const form = new FormData();
    form.append("file", file);
    void update("upload", form);
  }

  function download(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    form.reset();
    void update("download", status?.downloadConfigured ? {} : {
      account_id: fields.get("account_id"), license_key: fields.get("license_key"),
    });
  }

  return (
    <Card className="border-border bg-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-[15px]">
          <Globe className="h-4 w-4 text-accent" />
          {labels.geoipTitle}
        </CardTitle>
        <CardDescription>{labels.geoipDesc}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="rounded-md border border-border bg-raised/50 px-4 py-3" aria-live="polite">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px] font-medium">
              {busy === "loading" ? <RefreshCw className="h-4 w-4 animate-spin" /> : status?.loaded ? (
                <CheckCircle2 className="h-4 w-4 text-accent" />
              ) : <XCircle className="h-4 w-4 text-muted-foreground" />}
              {busy === "loading" ? labels.geoipTitle : !status ? labels.geoipLoadFail :
                status.loaded ? labels.geoipActive : labels.geoipInactive}
            </div>
            <Button variant="outline" size="sm" onClick={() => void update("reload")} disabled={!!busy}>
              <RefreshCw className={busy === "reload" ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
              {labels.geoipReloadBtn}
            </Button>
          </div>
          {status?.loaded && (
            <dl className="mt-2 grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
              <div><dt className="text-muted-foreground">{labels.geoipSource}</dt>
                <dd>{labels.geoipSources[status.source]}</dd></div>
              <div><dt className="text-muted-foreground">{labels.geoipDbSize}</dt>
                <dd>{fmt(labels.geoipSize, { size: (status.fileSize / 1024 / 1024).toFixed(2) })}</dd></div>
              <div><dt className="text-muted-foreground">{labels.geoipLastUpdate}</dt>
                <dd>{formatTime(status.builtAt)}</dd></div>
            </dl>
          )}
        </div>
        <div className="space-y-2">
          <Label htmlFor="geoip-file">{labels.geoipUploadLabel}</Label>
          <div className="flex flex-wrap gap-2">
            <Input id="geoip-file" ref={fileRef} type="file" accept=".mmdb,application/octet-stream"
              disabled={!!busy} className="min-w-0 flex-1 bg-raised text-xs" />
            <Button variant="outline" size="sm" onClick={upload} disabled={!!busy}>
              <Upload className="h-3.5 w-3.5" />{labels.geoipUploadBtn}
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">{labels.geoipUploadHint}</p>
        </div>
        <form className="space-y-2" autoComplete="off" onSubmit={download}>
          <h4 className="text-[13px] font-medium">{labels.geoipLicenseLabel}</h4>
          <div className="flex flex-col gap-2 sm:flex-row">
            {!status?.downloadConfigured && <>
              <Input name="account_id" inputMode="numeric" pattern="[0-9]+" placeholder={labels.geoipAccount}
                aria-label={labels.geoipAccount} required disabled={!!busy} className="min-w-0 bg-raised sm:flex-1" />
              <Input name="license_key" type="password" placeholder={labels.geoipLicensePlaceholder}
                aria-label={labels.geoipLicensePlaceholder} required disabled={!!busy} className="min-w-0 bg-raised sm:flex-1" />
            </>}
            <Button type="submit" variant="outline" size="sm" disabled={!!busy}>
              {busy === "download" ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
              {labels.geoipDownloadBtn}
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">
            {status?.downloadConfigured ? labels.geoipEnvReady : labels.geoipLicenseHint}
          </p>
        </form>
      </CardContent>
    </Card>
  );
}
