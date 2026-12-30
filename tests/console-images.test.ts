import assert from "node:assert/strict";
import { test } from "node:test";
import { unstable_doesMiddlewareMatch } from "next/experimental/testing/server";
import { NextRequest } from "next/server";
import nextConfig from "../next.config";
import { config, proxy } from "../src/proxy";

const matches = (url: string) => unstable_doesMiddlewareMatch({ config, nextConfig, url });

test("控制台禁用服务端图片优化、远程来源及重定向", () => {
  const { images } = nextConfig;
  assert.equal(images?.unoptimized, true);
  assert.deepEqual(images.remotePatterns, []);
  assert.deepEqual(images.domains ?? [], []);
  assert.equal(images.maximumRedirects, 0);
  assert.equal(images.dangerouslyAllowLocalIP, false);
  assert.equal(images.dangerouslyAllowSVG, false);
});

test("图片入口与受保护 API 一样在解析参数前拒绝匿名请求", async () => {
  for (const path of ["/api/stats", "/_next/image", "/_next/image?url=%2Ffile.svg&w=640&q=75"]) {
    assert.equal(matches(path), true, path);
    const response = await proxy(new NextRequest(new URL(path, "https://console.invalid")));
    assert.equal(response.status, 401, path);
    assert.equal((await response.json()).success, false);
  }
});

test("登录页、静态文件和登录所需的公开接口保持可用", async () => {
  for (const path of ["/login", "/_next/static/chunks/app.js", "/file.svg"]) {
    assert.equal(matches(path), false, path);
  }
  const response = await proxy(new NextRequest("https://console.invalid/api/supabase-config"));
  assert.equal(response.headers.get("x-middleware-next"), "1");
});
