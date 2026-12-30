const DAY_MS = 86_400_000;
export const ATTACK_LIMIT = 5000;
type Action = "blocked" | "detected" | "passed";
type Count = (action: Action, start: string, end: string) => Promise<number>;

type Counts = Record<Action, number>;
type Entry = { at: number; result: Promise<Counts> };
const HISTORY_TTL = 120_000;

// 仪表盘全局统计只缓存已结束的 UTC 自然日。当前日和滚动窗口始终实时计算。
export function createTrafficStats() {
  const history = new Map<number, Entry>();
  return async (now: number, count: Count) => {
    const today = Math.floor(now / DAY_MS) * DAY_MS;
    for (const [start, entry] of history) {
      if (start < today - 6 * DAY_MS || now - entry.at >= HISTORY_TTL || now < entry.at) {
        history.delete(start);
      }
    }

    async function counts(start: number, end: number): Promise<Counts> {
      if (start === end) return { blocked: 0, detected: 0, passed: 0 };
      const from = new Date(start).toISOString();
      const to = new Date(end).toISOString();
      const [blocked, detected, passed] = await Promise.all([
        count("blocked", from, to),
        count("detected", from, to),
        count("passed", from, to),
      ]);
      return { blocked, detected, passed };
    }

    function pastDay(start: number) {
      const cached = history.get(start);
      if (cached) return cached.result;
      const result = counts(start, start + DAY_MS).catch((err: unknown) => {
        if (history.get(start)?.result === result) history.delete(start);
        throw err;
      });
      history.set(start, { at: now, result });
      return result;
    }

    // 每次只并发查询一个窗口的三个动作，避免一次占满连接池。
    const trend = [];
    for (let i = 6; i >= 0; i--) {
      const start = today - i * DAY_MS;
      const date = new Date(start).toISOString().slice(0, 10);
      const values = i > 0 ? await pastDay(start) : await counts(today, now);
      trend.push({ date, ...values });
    }
    const lastDay = now === today ? trend[5] : await counts(now - DAY_MS, now);
    return { trend, lastDay };
  };
}

interface Attack {
  category: string | null;
  client_ip: string | null;
}

export async function attackRankings(
  page: (offset: number, size: number) => Promise<Attack[]>,
) {
  const categories = new Map<string, number>();
  const ips = new Map<string, number>();
  let size = 0;
  while (size < ATTACK_LIMIT) {
    const rows = await page(size, Math.min(1000, ATTACK_LIMIT - size));
    if (!rows.length) break;
    for (const { category, client_ip } of rows) {
      if (category) categories.set(category, (categories.get(category) ?? 0) + 1);
      if (client_ip) ips.set(client_ip, (ips.get(client_ip) ?? 0) + 1);
    }
    // PostgREST 可限制单页行数，按实际返回量推进。
    size += rows.length;
  }
  const rank = (map: Map<string, number>) => [...map].sort((a, b) => b[1] - a[1]);
  return {
    sample_size: size,
    categories: rank(categories).map(([category, count]) => ({ category, count })),
    top_ips: rank(ips).slice(0, 8).map(([ip, count]) => ({ ip, count })),
  };
}
