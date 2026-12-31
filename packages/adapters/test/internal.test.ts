import test from "node:test";
import assert from "node:assert/strict";
import {
  createToolWrapper,
  CxpAdapterDeniedError,
  formatDenial,
  normalizeToolCall,
  unknownToolBody,
} from "../src/index.ts";
import { parseToolInput } from "../src/internal.ts";

test("normalizeToolCall copies objects, merges positional+object, and wraps scalars", () => {
  assert.deepEqual(normalizeToolCall({ a: 1 }), { a: 1 });
  assert.deepEqual(normalizeToolCall([1, 2]), { input: [1, 2] });
  assert.deepEqual(normalizeToolCall("x", [{ b: 2 }]), { input: "x", b: 2 });
  assert.deepEqual(normalizeToolCall(7), { input: 7 });
});

test("parseToolInput fails closed on malformed JSON containers and keeps plain text", () => {
  assert.deepEqual(parseToolInput({ a: 1 }), { a: 1 });
  assert.deepEqual(parseToolInput('{"a":1}'), { a: 1 });
  assert.deepEqual(parseToolInput("  "), {});
  assert.deepEqual(parseToolInput(null), {});
  assert.deepEqual(parseToolInput("plain query"), { input: "plain query" });
  assert.throws(() => parseToolInput("{not-json"), /invalid_tool_input_json/);
  assert.throws(() => parseToolInput("[not-json"), /invalid_tool_input_json/);
});

test("formatDenial emits canonical snake_case denial body", () => {
  const body = formatDenial({
    decision: "DENY",
    allowed: false,
    reason: "policy_predicate_failed:amount_usd:lte",
    receipt: { body: {} },
    receiptSha256: "abc123",
  } as any);
  assert.equal(body.decision, "DENY");
  assert.equal(body.reason, "policy_predicate_failed:amount_usd:lte");
  assert.equal(body.receipt_sha256, "abc123");
  assert.ok(!("receiptSha256" in body));
  assert.deepEqual(Object.keys(body).sort(), [
    "decision",
    "reason",
    "receipt",
    "receipt_sha256",
  ]);
});

test("unknownToolBody uses canonical error shape", () => {
  assert.deepEqual(unknownToolBody("pay"), { error: "unknown_tool:pay" });
});

test("createToolWrapper builds canonical payloads and enforces fail-closed", async () => {
  const options = {
    defaultScope: {
      allowed_tools: ["issue_refund"],
      allowed_envs: ["staging"],
      max_amount_usd: 50,
      max_window_spend_usd: 100,
      max_calls_per_window: 5,
      window_seconds: 300,
      require_human_quorum: false,
    },
  };
  const wrapper = createToolWrapper({
    toolName: "issue_refund",
    options,
    extractor: { extract: (input) => ({ args: normalizeToolCall(input) }) },
  });
  assert.equal(wrapper.toolName, "issue_refund");
  const payload = wrapper.buildPayload({ amount_usd: 10 });
  assert.ok(String(payload["id"]).startsWith("cxp_"));
  assert.deepEqual(payload, {
    jsonrpc: "2.0",
    id: payload["id"],
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 10 } },
  });
  assert.equal(await wrapper.intercept({ amount_usd: 10, env: "staging" }), "pass");
  await assert.rejects(
    () => wrapper.enforce({ amount_usd: 500, env: "staging" }),
    (err: unknown) => err instanceof CxpAdapterDeniedError
  );
});

test("createToolWrapper fails closed when the extractor throws", async () => {
  const wrapper = createToolWrapper({
    toolName: "issue_refund",
    options: {
      defaultScope: {
        allowed_tools: ["issue_refund"],
        allowed_envs: ["staging"],
        max_amount_usd: 50,
        max_window_spend_usd: 100,
        max_calls_per_window: 5,
        window_seconds: 300,
        require_human_quorum: false,
      },
    },
    extractor: {
      extract: () => {
        throw new Error("malformed tool input");
      },
    },
  });
  const denied = await wrapper.evaluate({ bad: true });
  assert.equal(denied.allowed, false);
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.reason, "adapter_extract_failed");
  assert.ok(denied.receipt && denied.receiptSha256);
  assert.equal(await wrapper.intercept({ bad: true }), "deny");
  await assert.rejects(
    () => wrapper.enforce({ bad: true }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "adapter_extract_failed"
  );
});

test("CxpAdapterDeniedError appends actionable remediation hints for known reasons", () => {
  const err = new CxpAdapterDeniedError({
    decision: "DENY",
    allowed: false,
    reason: "mandate_expired",
    receipt: undefined,
    receiptSha256: undefined,
  } as any);
  assert.equal(err.reason, "mandate_expired");
  assert.match(err.message, /^CXP Gate DENY: mandate_expired — /);
  assert.match(err.message, /re-sign with a fresh timestamp/);

  const unknown = new CxpAdapterDeniedError({
    decision: "DENY",
    allowed: false,
    reason: "some_other_reason",
    receipt: undefined,
    receiptSha256: undefined,
  } as any);
  assert.equal(unknown.message, "CXP Gate DENY: some_other_reason");
});
