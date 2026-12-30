import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { create } from "tar";
import { gzipSync } from "node:zlib";
import { NextRequest } from "next/server";
import { GET, POST } from "../src/app/api/settings/geoip/route";
import { readArchive } from "../src/lib/waf/archive";
import { GeoIpDatabase } from "../src/lib/waf/geoip";
import { isStorageUrl } from "../src/lib/waf/geoip-download";

test("GeoIP 状态和数据库操作在读取文件前均校验管理员权限", async () => {
  const url = "https://console.invalid/api/settings/geoip";
  assert.equal((await GET(new NextRequest(url))).status, 401);
  assert.equal((await POST(new NextRequest(url, { method: "POST" }))).status, 401);
});

test("无效的 GeoIP 文件不会覆盖原文件，失败后可再次重载", async t => {
  const dir = await mkdtemp(join(tmpdir(), "neoaiwaf-city-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, "sample.mmdb");
  const db = new GeoIpDatabase(path);
  assert.equal((await db.reload()).loaded, false);
  await writeFile(path, "原始内容");
  const invalid = Buffer.alloc(128);
  invalid.write("MMDB");
  const results = await Promise.all([db.reload(), db.install(invalid, "upload"), db.reload()]);
  assert.ok(results.every(result => !result.loaded));
  assert.equal(db.status().loaded, false);
  assert.equal(db.lookup("192.0.2.1"), null);
  assert.equal(await readFile(path, "utf8"), "原始内容");
  assert.deepEqual(await readdir(dir), ["sample.mmdb"]);
});

test("MaxMind 下载仅允许官方 HTTPS 存储地址且不带非默认端口", () => {
  const origin = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";
  assert.equal(isStorageUrl("https://" + origin + "/download"), true);
  for (const url of ["", "/download", "http://" + origin, "https://" + origin + ":9090",
    "https://other.invalid/download", "https://" + origin + ".example.invalid/"]) {
    assert.equal(isStorageUrl(url), false);
  }
});

test("流式解压仅返回选中的文件，拒绝重复、损坏或过大的归档", { timeout: 5000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), "neoaiwaf-archive-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, "rules"));
  await writeFile(join(dir, "rules", "one.data"), "blue\n".repeat(9000));
  await writeFile(join(dir, "rules", "two.data"), "green");
  await writeFile(join(dir, "other.txt"), "ignore");
  const archive = join(dir, "sample.tar.gz");
  await create({ file: archive, cwd: dir, gzip: true }, ["rules", "other.txt"]);
  const data = await readFile(archive);
  const response = () => new Response(new Uint8Array(data));
  const select = (path: string) => path.endsWith(".data") ? path : null;
  const files = await readArchive(response(), select, 100_000);
  assert.equal(files.size, 2);
  assert.equal(files.get("rules/one.data")?.toString(), "blue\n".repeat(9000));
  assert.equal(files.get("rules/two.data")?.toString(), "green");
  await assert.rejects(readArchive(response(), () => "one", 100_000), /重复/);
  await assert.rejects(readArchive(response(), () => null, 100_000), /没有/);
  await assert.rejects(readArchive(response(), select, 16), /限制/);
  await assert.rejects(readArchive(response(), select, 1024), /限制|过大/);
  await assert.rejects(readArchive(new Response("无效"), select, 1024));
  await assert.rejects(readArchive(new Response(new Uint8Array(gzipSync("无效"))), select, 1024));
});
