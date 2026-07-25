/**
 * CRS 上游同步：从 GitHub coreruleset/coreruleset 官方 release 下载最新规则包，
 * 解析后按 rule_id 差异合并进平台的 CRS 原版规则集，并刷新 .data 词表与网关缓存。
 * 解析语义与种子生成（scripts/import-crs.mjs）完全一致，不会产生虚假 diff。
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { parseCrsFiles, type CrsRuleCandidate } from "@/lib/waf/crs-parser";
import { triggerGatewayReload } from "@/lib/waf/reload";

const REPO = "coreruleset/coreruleset";
const UA = "NeoAIWAF-CRS-Sync";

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
      const m = location.match(/\/releases\/tag\/v?([\d.]+)/);
      if (m) return m[1];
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
  return tag.replace(/^v/i, "");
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
  const buf = Buffer.from(await res.arrayBuffer());

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "crs-sync-"));
  try {
    const tgz = path.join(tmp, "crs.tar.gz");
    fs.writeFileSync(tgz, buf);
    execFileSync("tar", ["xzf", tgz, "-C", tmp]);
    const root = fs.readdirSync(tmp).find((d) => d.startsWith("coreruleset-"));
    if (!root) throw new Error("解压结果缺少 coreruleset- 目录");
    const rulesDir = path.join(tmp, root, "rules");
    const files = fs.readdirSync(rulesDir)
      .filter((f) => f.endsWith(".conf") || f.endsWith(".data"))
      .map((f) => ({ name: `rules/${f}`, content: fs.readFileSync(path.join(rulesDir, f), "utf-8") }));

    // 本地 crs-data 已有的词表文件也视为可用（pmFromFile 兼容性检查）
    const crsDataDir = path.resolve(process.cwd(), "crs-data");
    const localData = new Set(
      fs.existsSync(crsDataDir) ? fs.readdirSync(crsDataDir).filter((f) => f.endsWith(".data")) : [],
    );
    const parsed = parseCrsFiles(files, version, localData);
    return { rules: parsed.rules, skippedCount: parsed.skipped.length, dataFiles: parsed.dataFiles };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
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

  const targetVersion = opts.version ?? (await fetchLatestCrsVersion());
  const fromVersion = set.version ?? "0";
  if (targetVersion === fromVersion && !opts.force) {
    return {
      status: "already_latest", from_version: fromVersion, to_version: targetVersion,
      added: 0, updated: 0, removed: 0, total_upstream: 0, skipped_unsupported: 0, data_files_updated: 0,
    };
  }

  const { rules, skippedCount, dataFiles } = await downloadAndParse(targetVersion);
  if (rules.length === 0) throw new Error("上游包解析结果为空，已中止同步（本地规则未改动）");

  const { data: existing, error: exErr } = await client
    .from("waf_rules").select("id, rule_id, sort_order, name, description, category, severity, action, variables, operator, pattern, sec_rule, enabled")
    .eq("rule_set_id", ruleSetId);
  if (exErr) throw new Error(`读取现有规则失败：${exErr.message}`);
  const byRuleId = new Map((existing ?? []).map((r) => [r.rule_id as number, r]));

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
  const crsDataDir = path.resolve(process.cwd(), "crs-data");
  fs.mkdirSync(crsDataDir, { recursive: true });
  for (const f of dataFiles) {
    const safe = path.basename(f.name);
    const target = path.join(crsDataDir, safe);
    const prev = fs.existsSync(target) ? fs.readFileSync(target, "utf-8") : null;
    if (prev !== f.content) {
      fs.writeFileSync(target, f.content);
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

  void triggerGatewayReload("crs-upstream-sync");

  return {
    status: "synced",
    from_version: fromVersion,
    to_version: targetVersion,
    added,
    updated,
    removed,
    total_upstream: rules.length,
    skipped_unsupported: skippedCount,
    data_files_updated: dataFilesUpdated,
  };
}
