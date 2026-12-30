import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request, type Server } from "node:http";
import { test, type TestContext } from "node:test";
import { gzipSync } from "node:zlib";
import { copyHeaders, forwardHttp, inspectBody } from "../src/lib/gateway/http";

async function listen(t: TestContext, server: Server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return new URL(`http://127.0.0.1:${address.port}/upload`);
}

async function upload(url: URL, bytes: Buffer, chunked: boolean) {
  const req = request(url, {
    method: "POST", timeout: 3000,
    headers: { "content-type": "application/octet-stream", "x-ignored": "unused",
      ...(chunked ? {} : { "content-length": bytes.length }) },
  });
  req.on("timeout", () => req.destroy(new Error("上传超时")));
  const response = once(req, "response");
  if (chunked) {
    req.write(bytes.subarray(0, 2400));
    await new Promise<void>(resolve => setImmediate(resolve));
    req.end(bytes.subarray(2400));
  } else req.end(bytes);
  const [res] = await response as [import("node:http").IncomingMessage];
  const chunks: Buffer[] = [];
  for await (const chunk of res) chunks.push(chunk as Buffer);
  return { status: res.statusCode, headers: res.headers, bytes: Buffer.concat(chunks) };
}

test("网关按原始字节转发二进制和超限上传，保留压缩数据和多值响应头", async t => {
  const cookies = ["lang=zh", "view=compact"];
  let inspected = "", forwarded = Buffer.alloc(0);
  const target = await listen(t, createServer(async (req, res) => {
    const parts: Buffer[] = [];
    for await (const chunk of req) parts.push(chunk as Buffer);
    forwarded = Buffer.concat(parts);
    const bytes = gzipSync(forwarded);
    res.writeHead(req.headers["x-ignored"] ? 400 : 201, {
      "set-cookie": cookies, "content-encoding": "gzip", "content-length": bytes.length,
      "x-temporary": "temporary", "x-label": "original",
    });
    res.end(bytes);
  }));
  const proxy = await listen(t, createServer(async (req, res) => {
    const body = await inspectBody(req, 1024);
    inspected = body.text;
    const headers = copyHeaders(req, ["X-Ignored"]);
    headers.host = target.host;
    await forwardHttp(req, res, {
      url: target, headers, body, timeout: 3000, requestId: "local",
      ops: { response_set: { "X-Label": "updated" }, response_remove: ["X-Temporary"] },
    });
  }));
  for (const size of [0, 32, 1024, 1025, 200_000]) {
    const bytes = Buffer.alloc(size, 0xfe);
    for (const chunked of [false, true]) {
      const result = await upload(proxy, bytes, chunked);
      assert.equal(result.status, 201);
      assert.equal(inspected, size <= 1024 ? bytes.toString("utf8") : "");
      assert.ok(forwarded.equals(bytes));
      assert.equal(result.headers["x-label"], "updated");
      assert.equal(result.headers["x-temporary"], undefined);
      assert.deepEqual(result.headers["set-cookie"], cookies);
      assert.equal(result.headers["content-encoding"], "gzip");
      assert.ok(result.bytes.equals(gzipSync(bytes)));
    }
  }
});
