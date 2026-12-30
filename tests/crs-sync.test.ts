import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crsVersion } from "../src/lib/waf/crs-sync";
import { validateCrsFiles, withCrsDefaults, type CrsRuleCandidate } from "../src/lib/waf/crs-parser";
import { compileRuleRows, invalidateRuleCache } from "../src/lib/waf/store";
import { executeOperator } from "../src/lib/waf/operators";

const rows: CrsRuleCandidate[] = JSON.parse(readFileSync("crs-data/crs-rules.json", "utf8"));

test("规则热加载立即刷新词表，保持大小写无关的匹配", () => {
  const cwd = process.cwd();
  const dir = mkdtempSync(join(tmpdir(), "waf-phrases-"));
  try {
    process.chdir(dir);
    mkdirSync("crs-data");
    const match = (value: string) => executeOperator("@pmfromfile", "fruit.data", value);
    writeFileSync("crs-data/fruit.data", "# comment\nBlueberry\n");
    assert.equal(match("BLUEBERRY").matchedValue, "Blueberry");
    assert.equal(match("comment").matched, false);
    writeFileSync("crs-data/fruit.data", "Pear\n");
    assert.equal(match("pear").matched, false);
    invalidateRuleCache();
    assert.equal(match("PEAR").matchedValue, "Pear");
    assert.equal(match("blueberry").matched, false);
  } finally {
    process.chdir(cwd);
    invalidateRuleCache();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("初次安装和上游同步均保留唯一的默认动作，单独计数上游规则", () => {
  const imported = withCrsDefaults(rows);
  assert.equal(imported.length, rows.length + 1);
  assert.equal(imported[0].rule_id, 900001);
  assert.equal(imported[0].sort_order, 0);
  assert.equal(compileRuleRows(imported).defaultAction, "pass");
  assert.deepEqual(imported.slice(1), rows);
  assert.throws(() => withCrsDefaults(imported), /保留/);
  assert.throws(() => withCrsDefaults([...rows, rows[0]]), /重复/);
});

test("版本、必需文件或评分链不完整时拒绝覆盖现有 CRS", () => {
  assert.equal(crsVersion("v4.28.0"), "4.28.0");
  assert.equal(crsVersion("4.28.0"), "4.28.0");
  for (const version of [null, true, 123, "", "4..1", "4.28", "4.28.0/additional"]) {
    assert.throws(() => crsVersion(version));
  }
  const files = [...new Set(rows.map(row => row.description.match(/REQUEST-[\w-]+\.conf/)?.[0]))]
    .filter((file): file is string => !!file).map(name => ({ name: "rules/" + name, content: "规则" }));
  validateCrsFiles(files);
  assert.throws(() => validateCrsFiles(files.slice(1)), /不完整/);
  for (const id of [901100, 901200, 949110]) {
    assert.throws(() => withCrsDefaults(rows.filter(row => row.rule_id !== id)), /评分/);
  }
});
