import assert from "node:assert/strict";
import { executeOperator } from "../src/lib/waf/operators";

assert.equal(executeOperator("@validatebyterange", "1-255", "中文消息").matched, false);
assert.equal(executeOperator("@validatebyterange", "1-255", "ASCII text").matched, false);
assert.equal(executeOperator("@validatebyterange", "1-255", "bad\u0000text").matched, true);

console.log("validateByteRange UTF-8 byte handling: ok");
