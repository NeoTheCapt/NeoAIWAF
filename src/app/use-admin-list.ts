"use client";

import { useEffect, useState } from "react";
import { ADMIN_PAGE_SIZE } from "@/lib/admin-list-query";

interface ListPage<T> {
  items: T[];
  total: number;
}

export function useAdminList<T>(kind: "security" | "system" | "users", filters: Record<string, string>, search: string, enabled = true) {
  const [page, setPage] = useState(1);
  const [revision, setRevision] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const failed = errorStatus !== null;
  const [data, setData] = useState<ListPage<T>>({ items: [], total: 0 });
  const q = search.trim();
  const params = new URLSearchParams({ page: String(page), page_size: String(ADMIN_PAGE_SIZE) });
  for (const [key, value] of Object.entries(filters)) {
    if (value !== "all") params.set(key, value);
  }
  if (q) params.set("q", q);
  const resource = kind === "users" ? kind : `${kind}-logs`;
  const url = `/api/admin/${resource}?${params}`;

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const { signal } = controller;
    setLoading(true);
    setErrorStatus(null);
    async function load() {
      try {
        const response = await fetch(url, { cache: "no-store", signal });
        const json = (await response.json()) as { success: boolean; data?: ListPage<T> };
        if (signal.aborted) return;
        if (response.status === 416 && page > 1) {
          setPage(1);
          return;
        }
        if (!response.ok || !json.success || !json.data) {
          setErrorStatus(response.status);
          return;
        }
        const lastPage = Math.max(1, Math.ceil(json.data.total / ADMIN_PAGE_SIZE));
        if (page > lastPage) setPage(lastPage);
        else setData(json.data);
      } catch {
        if (!signal.aborted) setErrorStatus(0);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    const timer = setTimeout(load, q ? 200 : 0);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [url, page, revision, q, enabled]);

  const total = failed ? 0 : data.total;
  return {
    items: !enabled || failed || loading ? [] : data.items, total, loading, failed, forbidden: errorStatus === 403, page, setPage,
    totalPages: Math.max(1, Math.ceil(total / ADMIN_PAGE_SIZE)),
    refresh: () => setRevision(n => n + 1),
  };
}
