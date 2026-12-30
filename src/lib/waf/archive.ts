import { Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { Parser } from "tar";

/** 只在内存中读取白名单内的普通文件，不将归档中的路径交给文件系统。 */
export async function readArchive(
  response: Response,
  select: (path: string) => string | null,
  maxBytes: number,
) {
  const files = new Map<string, Buffer>();
  const parser = new Parser({
    strict: true,
    onReadEntry(entry) {
      const name = entry.type === "File" ? select(entry.path) : null;
      if (!name) {
        entry.resume();
        return;
      }
      if (entry.size > maxBytes || files.has(name)) {
        parser.abort(new Error("归档文件过大或重复"));
        return;
      }
      const parts: Buffer[] = [];
      entry.on("data", (chunk: Buffer) => { parts.push(chunk); });
      entry.on("end", () => { files.set(name, Buffer.concat(parts)); });
    },
  });
  if (!response.body) throw new Error("下载的数据为空");
  const reader = response.body.getReader();
  async function* compressed() {
    let size = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) return;
        size += value.byteLength;
        if (size > maxBytes) throw new Error("下载文件超出大小限制");
        yield value;
      }
    } finally {
      await reader.cancel().catch(() => undefined);
      reader.releaseLock();
    }
  }
  // tar.Parser 并非 Node Writable。用标准流接收解压块并把解析错误传回 pipeline。
  let size = 0;
  const destination = new Writable({
    write(chunk: Buffer, _encoding, next) {
      size += chunk.length;
      if (size > maxBytes) return next(new Error("解压数据超出大小限制"));
      parser.write(chunk);
      next();
    },
    final(done) {
      parser.end(done);
    },
  });
  parser.on("error", (err: Error) => destination.destroy(err));
  await pipeline(compressed, createGunzip(), destination);
  if (!files.size) throw new Error("归档中没有需要的文件");
  return files;
}
