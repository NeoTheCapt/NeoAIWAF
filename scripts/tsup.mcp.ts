import { defineConfig } from "tsup";

// Agent 主机只需要 Node 和此单文件，不需要控制台源码、数据库配置或开发依赖。
export default defineConfig({
  entry: ["src/mcp/stdio.ts"],
  format: ["cjs"],
  platform: "node",
  target: "node20",
  outDir: "dist/mcp",
  clean: true,
  outExtension: () => ({ js: ".cjs" }),
  splitting: false,
  noExternal: [/.*/],
  sourcemap: false,
});
