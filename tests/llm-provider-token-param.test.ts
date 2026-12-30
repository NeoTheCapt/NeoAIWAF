import assert from "node:assert/strict";
import { normalizeReasoningEffort } from "../src/app/api/llm-configs/config";
import { needsMaxCompletionTokens, supportsCustomTemperature } from "../src/lib/llm/provider";

assert.equal(needsMaxCompletionTokens("gpt-5.6-sol"), true);
assert.equal(needsMaxCompletionTokens("gpt-5"), true);
assert.equal(needsMaxCompletionTokens("gpt-5.4"), true);
assert.equal(needsMaxCompletionTokens("o1"), true);
assert.equal(needsMaxCompletionTokens("o3-mini"), true);
assert.equal(needsMaxCompletionTokens("gpt-4o"), false);
assert.equal(needsMaxCompletionTokens("claude-sonnet-4"), false);

assert.equal(supportsCustomTemperature("gpt-5.6-sol"), false);
assert.equal(supportsCustomTemperature("gpt-5"), false);
assert.equal(supportsCustomTemperature("o3-mini"), false);
assert.equal(supportsCustomTemperature("gpt-4o"), true);
assert.equal(supportsCustomTemperature("claude-sonnet-4"), true);

assert.equal(normalizeReasoningEffort("   "), null);
assert.equal(normalizeReasoningEffort(" HIGH "), "high");
const invalid = normalizeReasoningEffort("invalid");
assert.ok(invalid && typeof invalid === "object");
assert.match(invalid.error, /reasoning_effort/);

console.log("llm token, temperature and reasoning effort: ok");
