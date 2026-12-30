interface Page<T> {
  data: T[] | null;
  error: { message: string } | null;
  count: number | null;
  status: number;
}

/** 调用方须按唯一键稳定排序。按实际页长推进，兼容小于请求页长的服务端上限。 */
export async function readPages<T>(
  label: string,
  query: (from: number, to: number) => PromiseLike<Page<T>>,
  limit = Infinity,
): Promise<T[]> {
  const rows: T[] = [];
  let target = limit;
  while (rows.length < target) {
    const offset = rows.length;
    const page = await query(offset, Math.min(offset + 1000, target) - 1);
    if (offset > 0 && page.status === 416 && page.count === null && Number.isFinite(limit)) break;
    if (page.error) throw new Error(`${label}失败：${page.error.message}`);
    if (offset === 0) {
      if (page.count === null && !Number.isFinite(limit)) throw new Error(`${label}失败：缺少总数`);
      target = Math.min(limit, page.count ?? limit);
    }
    if (!page.data?.length) {
      if (!Number.isFinite(limit) && offset < target) throw new Error(`${label}失败：数据不完整，请重试`);
      break;
    }
    rows.push(...page.data);
  }
  return rows;
}
