export const ADMIN_PAGE_SIZE = 20;

export function adminListParams(params: URLSearchParams, kind: "system" | "security" | "users") {
  const system = kind === "system";
  const size = Number(params.get("page_size") ?? params.get("limit"));
  const pageSize = Number.isSafeInteger(size) && size > 0
    ? Math.min(size, system ? 200 : 100)
    : system ? 50 : ADMIN_PAGE_SIZE;
  const requested = Number(params.get("page"));
  const page = Number.isSafeInteger(requested * pageSize) && Number.isInteger(requested) && requested > 0 ? requested : 1;
  const keyword = (params.get("q") ?? params.get("keyword") ?? "").trim();
  return { page, pageSize, keyword };
}

export function literalPattern(keyword: string) {
  return `%${keyword.replace(/[%_\\]/g, "\\$&")}%`;
}

// PostgREST 的 or 过滤器需要单独引用含逗号、括号或双引号的值。
export function adminSearch(keyword: string, kind: "security" | "users") {
  const pattern = JSON.stringify(literalPattern(keyword));
  const columns = kind === "users" ? ["email", "full_name"] : ["email", "detail", "ip"];
  return columns.map(column => `${column}.ilike.${pattern}`).join(",");
}
