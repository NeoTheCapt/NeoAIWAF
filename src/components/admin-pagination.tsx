"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

interface PaginationProps {
  total: number;
  page: number;
  totalPages: number;
  loading: boolean;
  setPage: (page: number) => void;
}

export function AdminPagination({ total, page, totalPages, loading, setPage }: PaginationProps) {
  const { t } = useI18n();
  if (total === 0) return null;
  return (
    <div className="mt-3 flex items-center justify-between">
      <span className="font-mono text-[11px] text-muted-foreground" aria-live="polite">
        {total} · {page}/{totalPages}
      </span>
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" className="h-7" aria-label={t.secLogs.prev}
          disabled={loading || page <= 1} onClick={() => setPage(page - 1)}>
          <ChevronLeft className="h-3.5 w-3.5" />
        </Button>
        <Button variant="outline" size="sm" className="h-7" aria-label={t.secLogs.next}
          disabled={loading || page >= totalPages} onClick={() => setPage(page + 1)}>
          <ChevronRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}
