import { serveStdio, StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { readConfig } from "./config";
import { McpError } from "./security";
import { createNeoServer } from "./server";

// stdout 只承载 MCP 消息，配置错误和审计摘要均写入 stderr。
try {
  const server = createNeoServer(readConfig(process.env));
  const handle = serveStdio(() => server, {
    transport: new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: 1024 * 1024 }),
    onerror: () => process.stderr.write("NeoAIWAF MCP 协议请求未完成\n"),
  });
  const stop = () => { void handle.close().catch(() => { process.exitCode = 1; }); };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
} catch (error) {
  process.stderr.write((error instanceof McpError ? error.message : "NeoAIWAF MCP 启动失败") + "\n");
  process.exitCode = 1;
}
