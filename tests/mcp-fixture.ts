import assert from "node:assert/strict";
import type { TestContext } from "node:test";
import { Client, InMemoryTransport, type CallToolResult } from "@modelcontextprotocol/client";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { readConfig, type Environment } from "../src/mcp/config";
import type { Fetcher } from "../src/mcp/http";
import { createNeoServer } from "../src/mcp/server";

export const base = "https://console.invalid/console";
export const marker = String(process.pid) + "-" + Date.now();
export const ok = (data: unknown) => Response.json({ success: true, data });
export const profile = (role = "admin") => ({ userId: "operator", status: "active", role });
export const textOf = (result: CallToolResult) => {
  const content = result.content?.[0];
  assert.equal(content?.type, "text");
  return content.text;
};

export async function fixture(t: TestContext, options: {
  write?: boolean;
  scope?: string;
  era?: "legacy" | "auto";
  account?: () => Response;
  response?: (url: URL, init: RequestInit) => Response | Promise<Response>;
  approval?: (message: string) => boolean | "decline";
  env?: Environment;
  fetcher?: Fetcher;
  reviewRound?: (params: Record<string, unknown>) => void;
} = {}) {
  const requests: { url: URL; method: string; body: unknown }[] = [];
  const audit: string[] = [];
  const reviews: string[] = [];
  let verifications = 0;
  const fetcher: Fetcher = async (input, init = {}) => {
    const url = new URL(String(input));
    assert.equal(url.origin, new URL(base).origin);
    assert.equal(init.redirect, "error");
    assert.equal(new Headers(init.headers).get("x-session"), marker);
    if (url.pathname === "/console/api/auth/session" && init.method === "GET") {
      verifications++;
      return options.account?.() ?? ok(profile());
    }
    requests.push({
      url, method: init.method!,
      body: typeof init.body === "string" ? JSON.parse(init.body) : init.body,
    });
    return options.response?.(url, init) ?? ok({ accepted: true });
  };

  const config = readConfig({
    NEOAIWAF_URL: base, NEOAIWAF_SESSION: marker,
    NEOAIWAF_MCP_WRITE: options.write ? "true" : undefined,
    NEOAIWAF_MCP_TOOLS: options.scope,
    ...options.env,
  });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  if (options.reviewRound) {
    const send = clientSide.send.bind(clientSide);
    clientSide.send = async (message, extra) => {
      if ("method" in message && message.method === "tools/call" && message.params?.requestState) {
        options.reviewRound!(message.params);
      }
      return send(message, extra);
    };
  }
  const handle = serveStdio(() => createNeoServer(config, {
    fetcher: options.fetcher ?? fetcher,
    audit(line) { audit.push(line); },
  }), { transport: serverSide });
  const client = new Client({ name: "neoaiwaf-test", version: "1.0.0" }, {
    capabilities: options.approval ? { elicitation: { form: {} } } : {},
    versionNegotiation: { mode: options.era ?? "legacy" },
  });
  if (options.approval) {
    client.setRequestHandler("elicitation/create", request => {
      reviews.push(request.params.message);
      const approve = options.approval!(request.params.message);
      if (approve === "decline") return { action: "decline" };
      return { action: "accept", content: { approve } };
    });
  }
  t.after(async () => {
    await client.close();
    await handle.close();
  });
  await client.connect(clientSide, { timeout: 3500 });
  return {
    client, requests, audit, reviews,
    verifications: () => verifications,
    async list() { return (await client.listTools()).tools.map(tool => tool.name); },
    call(name: string, args: Record<string, unknown> = {}) {
      return client.callTool({ name, arguments: args }, { timeout: 5000 });
    },
  };
}
