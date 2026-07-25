// 规则加载与编译缓存（DB -> 已解析规则链）

import { getSupabaseClient } from "@/storage/database/supabase-client";
import type { ParsedRule, WafRuleRow } from "./types";
import { parseRuleText } from "./parser";

interface CacheEntry {
  ruleChains: ParsedRule[][];
  ruleCount: number;
  loadedAt: number;
}

const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 15_000;

/** 加载指定规则集下全部启用规则并编译（带短 TTL 缓存） */
export async function loadCompiledRules(ruleSetId: string): Promise<{
  ruleChains: ParsedRule[][];
  ruleCount: number;
  errors: string[];
}> {
  const cached = cache.get(ruleSetId);
  if (cached && Date.now() - cached.loadedAt < CACHE_TTL_MS) {
    return { ...cached, errors: [] };
  }

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("waf_rules")
    .select("rule_id, name, sec_rule, enabled")
    .eq("rule_set_id", ruleSetId)
    .eq("enabled", true)
    .order("rule_id", { ascending: true })
    .limit(500);
  if (error) throw new Error(`加载规则失败: ${error.message}`);

  const rows = (data ?? []) as Array<{
    rule_id: number;
    name: string;
    sec_rule: string;
    enabled: boolean;
  }>;

  const ruleChains: ParsedRule[][] = [];
  const errors: string[] = [];
  for (const row of rows) {
    try {
      const { rules, errors: parseErrors } = parseRuleText(row.sec_rule);
      if (parseErrors.length > 0) {
        errors.push(...parseErrors.map((e) => `规则 ${row.rule_id}: ${e}`));
      }
      ruleChains.push(...rules);
    } catch (err) {
      errors.push(`规则 ${row.rule_id} 编译失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  cache.set(ruleSetId, { ruleChains, ruleCount: ruleChains.length, loadedAt: Date.now() });
  return { ruleChains, ruleCount: ruleChains.length, errors };
}

/** 使规则集缓存失效（规则变更后调用） */
export function invalidateRuleCache(ruleSetId?: string): void {
  if (ruleSetId) {
    cache.delete(ruleSetId);
  } else {
    cache.clear();
  }
}

/** 获取应用应使用的规则集 ID（应用指定 -> 默认规则集） */
export async function resolveRuleSetId(appRuleSetId: string | null): Promise<string | null> {
  if (appRuleSetId) return appRuleSetId;
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("rule_sets")
    .select("id")
    .eq("is_default", true)
    .eq("status", "active")
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`查询默认规则集失败: ${error.message}`);
  return data?.id ?? null;
}

export type { WafRuleRow };
