"use client";

import { useEffect, useState } from "react";

/** 只读取功能开关。服务端在调用模型及批准写入时再次校验。 */
export function useAiGeneration() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      try {
        const res = await fetch("/api/settings?scope=features", { signal, cache: "no-store" });
        const body = await res.json();
        if (res.ok && body.success && !signal.aborted) setEnabled(body.data.aiAuditEnabled === true);
      } catch {
        // 开关暂不可用时保留入口，操作时由服务端返回具体错误。
      }
    }
    void load();
    return () => controller.abort();
  }, []);
  return enabled;
}
