/**
 * CRS 上游同步：从 GitHub coreruleset/coreruleset 官方 release 下载最新规则包，
 * 解析后按 rule_id 差异合并进平台的 CRS 原版规则集，并刷新 .data 词表与网关缓存。
 * 解析语义与种子生成（scripts/import-crs.mjs）完全一致，不会产生虚假 diff。
 */
import { readPages } from "@/storage/database/pages";
import fs from "node:fs";
import { readArchive } from "./archive";
import path from "node:path";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { parseCrsFiles, validateCrsFiles, withCrsDefaults, type CrsRuleCandidate } from "@/lib/waf/crs-parser";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { compileRuleRows, invalidateRuleCache } from "./store";

const REPO = "coreruleset/coreruleset";
const UA = "NeoAIWAF-CRS-Sync";

export function crsVersion(value: unknown): string {
  if (typeof value !== "string" || !/^v?\d+\.\d+\.\d+$/i.test(value) || value.length > 32) {
    throw new Error("CRS 版本号应为正式版本，例如 4.28.0");
  }
  return value.replace(/^v/i, "");
}

export interface CrsSyncReport {
  status: "synced" | "already_latest";
  from_version: string;
  to_version: string;
  added: number;
  updated: number;
  removed: number;
  total_upstream: number;
  skipped_unsupported: number;
  data_files_updated: number;
}

function ghHeaders(): Record<string, string> {
  const headers: Record<string, string> = { "User-Agent": UA, Accept: "application/vnd.github+json" };
  const token = process.env.GITHUB_TOKEN;
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

/** 查询上游最新正式版 tag（去掉 v 前缀）。
 *  主路径走 releases/latest 的 302 跳转解析 tag（非 API，不受 GitHub API 限流影响）；
 *  配置了 GITHUB_TOKEN 或主路径失败时回退 GitHub API。 */
export async function fetchLatestCrsVersion(): Promise<string> {
  if (!process.env.GITHUB_TOKEN) {
    try {
      const res = await fetch(`https://github.com/${REPO}/releases/latest`, {
        headers: { "User-Agent": UA },
        redirect: "manual",
        signal: AbortSignal.timeout(15_000),
      });
      const location = res.headers.get("location") ?? "";
      const m = location.match(/\/releases\/tag\/v?(\d+\.\d+\.\d+)$/);
      if (m) return crsVersion(m[1]);
    } catch {
      // 继续走 API 回退
    }
  }
  const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
    headers: ghHeaders(),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`查询上游版本失败（HTTP ${res.status}）`);
  const data = (await res.json()) as { tag_name?: string };
  const tag = data.tag_name?.trim();
  if (!tag) throw new Error("上游返回缺少 tag_name");
  return crsVersion(tag);
}

/** 下载并解析指定版本的 CRS 源码包（tag 归档，任何 release 都稳定存在）。 */
async function downloadAndParse(version: string): Promise<{
  rules: CrsRuleCandidate[];
  skippedCount: number;
  dataFiles: { name: string; content: string }[];
}> {
  const url = `https://github.com/${REPO}/archive/refs/tags/v${version}.tar.gz`;
  const res = await fetch(url, { headers: { "User-Agent": UA }, signal: AbortSignal.timeout(120_000) });
  if (!res.ok) throw new Error(`下载上游规则包失败（HTTP ${res.status}）：${url}`);
  const archive = await readArchive(res, path => {
    const match = /^coreruleset-[^/]+\/(rules\/[\w.-]+\.(?:conf|data))$/.exec(path);
    return match?.[1] ?? null;
  }, 64 * 1024 * 1024);
  const files = Array.from(archive, ([name, bytes]) => ({ name, content: bytes.toString("utf8") }));
  const crsDataDir = path.resolve(process.cwd(), "crs-data");
  const localData = new Set(
    fs.existsSync(crsDataDir) ? fs.readdirSync(crsDataDir).filter((f) => f.endsWith(".data")) : [],
  );
  validateCrsFiles(files);
  const parsed = parseCrsFiles(files, version, localData);
  return { rules: parsed.rules, skippedCount: parsed.skipped.length, dataFiles: parsed.dataFiles };
}

/** 与种子记录对齐的内容字段（enabled 刻意不在内——保留用户本地开关调整） */
const CONTENT_FIELDS: (keyof CrsRuleCandidate)[] = [
  "sort_order", "name", "description", "category", "severity", "action",
  "variables", "operator", "pattern", "sec_rule",
];

/** 同步指定 CRS 原版规则集到上游版本。 */
export async function syncCrsRuleSet(ruleSetId: string, opts: { version?: string; force?: boolean } = {}): Promise<CrsSyncReport> {
  const client = getSupabaseClient();
  const { data: set, error: setErr } = await client
    .from("rule_sets").select("id, name, version, source").eq("id", ruleSetId).single();
  if (setErr || !set) throw new Error("规则集不存在");
  if (set.source !== "crs-official") throw new Error("仅 CRS 官方原版规则集支持上游同步");

  const targetVersion = crsVersion(opts.version ?? (await fetchLatestCrsVersion()));
  const fromVersion = set.version ?? "0";
  if (targetVersion === fromVersion && !opts.force) {
    return {
      status: "already_latest", from_version: fromVersion, to_version: targetVersion,
      added: 0, updated: 0, removed: 0, total_upstream: 0, skipped_unsupported: 0, data_files_updated: 0,
    };
  }

  const { rules: upstream, skippedCount, dataFiles } = await downloadAndParse(targetVersion);
  const rules = withCrsDefaults(upstream);
  const compiled = compileRuleRows(rules);
  if (compiled.errors.length) throw new Error("同步前编译校验失败，" + compiled.errors[0]);
  const crsDataDir = path.resolve(process.cwd(), "crs-data");
  fs.mkdirSync(crsDataDir, { recursive: true });
  fs.accessSync(crsDataDir, fs.constants.W_OK);

  const existing = await readPages("读取现有规则", (from, to) => client
    .from("waf_rules").select("id, rule_id, sort_order, name, description, category, severity, action, variables, operator, pattern, sec_rule, enabled", from === 0 ? { count: "exact" } : {})
    .eq("rule_set_id", ruleSetId).order("rule_id").range(from, to));
  const byRuleId = new Map(existing.map((r) => [r.rule_id as number, r]));

  let added = 0;
  let updated = 0;
  let removed = 0;
  const upstreamIds = new Set<number>();

  for (const rule of rules) {
    upstreamIds.add(rule.rule_id);
    const cur = byRuleId.get(rule.rule_id);
    if (!cur) {
      const { error } = await client.from("waf_rules").insert({ ...rule, rule_set_id: ruleSetId, enabled: true });
      if (error) throw new Error(`新增规则 #${rule.rule_id} 失败：${error.message}`);
      added++;
      continue;
    }
    const changed = CONTENT_FIELDS.some((f) => String(cur[f] ?? "") !== String(rule[f] ?? ""));
    if (changed) {
      const patch: Record<string, unknown> = {};
      for (const f of CONTENT_FIELDS) patch[f] = rule[f];
      patch.updated_at = new Date().toISOString();
      const { error } = await client.from("waf_rules").update(patch).eq("id", cur.id);
      if (error) throw new Error(`更新规则 #${rule.rule_id} 失败：${error.message}`);
      updated++;
    }
  }

  for (const cur of existing ?? []) {
    if (!upstreamIds.has(cur.rule_id)) {
      const { error } = await client.from("waf_rules").delete().eq("id", cur.id);
      if (error) throw new Error(`移除规则 #${cur.rule_id} 失败：${error.message}`);
      removed++;
    }
  }

  // 刷新 .data 词表（pmFromFile 依赖）
  let dataFilesUpdated = 0;
  for (const f of dataFiles) {
    const safe = path.basename(f.name);
    const target = path.join(crsDataDir, safe);
    const prev = fs.existsSync(target) ? fs.readFileSync(target, "utf-8") : null;
    if (prev !== f.content) {
      // 同目录原子替换，网关重载时不会读到写了一半的词表。
      const staged = target + ".tmp-" + crypto.randomUUID();
      try {
        fs.writeFileSync(staged, f.content, { flag: "wx" });
        fs.renameSync(staged, target);
      } finally {
        fs.rmSync(staged, { force: true });
      }
      dataFilesUpdated++;
    }
  }

  // 更新规则集元信息（规则计数由 API 实时聚合，无需落库）
  const { error: upErr } = await client.from("rule_sets").update({
    version: targetVersion,
    description: `OWASP CRS ${targetVersion} 官方原版收录（支持从上游同步更新）。异常评分模型 + libinjection 检测，覆盖 SQLi/XSS/RCE/LFI/协议攻击等全谱系。`,
    updated_at: new Date().toISOString(),
  }).eq("id", ruleSetId);
  if (upErr) throw new Error(`更新规则集信息失败：${upErr.message}`);

  invalidateRuleCache(ruleSetId);
  await triggerGatewayReload("crs-upstream-sync");

  return {
    status: "synced",
    from_version: fromVersion,
    to_version: targetVersion,
    added,
    updated,
    removed,
    total_upstream: upstream.length,
    skipped_unsupported: skippedCount,
    data_files_updated: dataFilesUpdated,
  };
}
