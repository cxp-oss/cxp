import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluateToolGate,
  evaluateToolGateAsync,
  type AsyncToolGateStore,
  InMemoryToolGateStore,
  canonicalDigest,
  parseStrictJson,
  type ToolGateInput,
  type ToolGateStore,
  type ReserveOutcome,
  type ProofMarkOutcome,
} from "../src/index.ts";

const CONFIG = `{"constraint_set":{"id":"cxp-gate-1","version":"1"},"max_age":{"breakers":10,"key":10,"replay":10,"revocation":10,"velocity":10},"reservation_ttl":30,"side_effect_tools":["refund"],"trusted_issuers":["https://auth.example"]}`;
const CALL = `{"arguments":{"amount":50,"currency":"USD","reason":"customer"},"audience":"https://api.example","caller":"agent:1","tool":"refund"}`;
const VIEW = `{"audience":"https://api.example","call_digest":"f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201","caller":"agent:1","constraints":[{"constraint_type":"exact","path":"arguments.currency","value":"USD"},{"constraint_type":"exact","path":"arguments.reason","value":"customer"},{"constraint_type":"range","max":100,"min":0,"path":"arguments.amount"}],"issuer":"https://auth.example","key_refs":[{"epoch":3,"kid":"k1"}],"limits":[{"id":"call-60","kind":"calls","limit":10,"window_seconds":60},{"extractor":"arguments.amount","id":"spend-300","kind":"spend","limit":500,"unit":"USD","unit_extractor":"arguments.currency","window_seconds":300}],"proof":{"id":"proof-1"},"tools":["refund"],"valid_from":"2026-12-16T00:00:00Z","valid_until":"2026-12-18T00:00:00Z","version":0}`;
const CONTRACT = `{"allowed_paths":["arguments.amount","arguments.currency","arguments.reason"],"constraint_set":{"id":"cxp-gate-1","version":"1"},"contract_id":"refund-v1","extractors":[{"path":"arguments.amount","type":"number"},{"path":"arguments.currency","type":"string"},{"path":"arguments.reason","type":"string"}],"tool":"refund","version":0}`;
const SNAPSHOT = `{"breakers":{"as_of":"2026-12-17T00:00:00Z","complete":true,"entries":[]},"key":{"as_of":"2026-12-17T00:00:00Z","entries":[{"epoch":3,"kid":"k1","not_after":"2027-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z","status":"active"}]},"observed_at":"2026-12-17T00:00:00Z","replay":{"as_of":"2026-12-17T00:00:00Z","complete":true,"proof_id":"proof-1","status":"unseen"},"revocation":{"as_of":"2026-12-17T00:00:00Z","authorization_status":"valid","complete":true},"snapshot_id":"s1","velocity":{"as_of":"2026-12-17T00:00:00Z","store_id":"v1","windows":[{"committed":2,"id":"call-60","kind":"calls","reserved":0},{"committed":150,"id":"spend-300","kind":"spend","reserved":0}]},"version":0}`;
const NOW = "2026-12-17T00:00:00Z";

type JsonObj = Record<string, any>;
const clone = (text: string): JsonObj => JSON.parse(text) as JsonObj;
const text = (value: unknown): string => JSON.stringify(value);

function baseInput(overrides: Partial<ToolGateInput> = {}): ToolGateInput {
  return {
    call: CALL,
    view: VIEW,
    contract: CONTRACT,
    snapshot: SNAPSHOT,
    config: CONFIG,
    evaluationTime: NOW,
    disposition: "enforce",
    store: new InMemoryToolGateStore(),
    ...overrides,
  };
}

test("gate-00 KAT-01: common fixture allows and commits reservation", () => {
  assert.equal(canonicalDigest(parseStrictJson(CALL)), "f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201");
  assert.equal(canonicalDigest(parseStrictJson(VIEW)), "819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348");
  const r = evaluateToolGate(baseInput());
  assert.equal(r.decision, "allow");
  assert.equal(r.reason_code, "allowed");
  assert.equal(r.receipt.action_taken, "forwarded");
  assert.deepEqual(r.receipt.call_binding, {
    tool: "refund",
    caller: "agent:1",
    audience: "https://api.example",
    call_digest: "f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201",
  });
  assert.equal(r.receipt.view_sha256, "819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348");
  assert.equal(r.receipt.contract_id, "refund-v1");
  assert.deepEqual(r.receipt.state, parseStrictJson(SNAPSHOT));
  assert.ok(r.receipt.reservation);
  assert.equal(r.receipt.reservation.state, "committed");
  assert.equal(r.receipt.checks.length, 11);
  assert.ok(r.receipt.checks.every((c) => c.result === "pass" && c.reason_code === null));
});

function mutateCall(
  fn: (c: JsonObj) => void,
  updateDigest = true
): { call: string; view: string } {
  const c = clone(CALL);
  fn(c);
  const call = text(c);
  if (!updateDigest) return { call, view: VIEW };
  const v = clone(VIEW);
  v.call_digest = canonicalDigest(c);
  return { call, view: text(v) };
}
function mutateView(fn: (v: JsonObj) => void): string {
  const v = clone(VIEW);
  fn(v);
  return text(v);
}
function mutateSnapshot(fn: (s: JsonObj) => void): string {
  const s = clone(SNAPSHOT);
  fn(s);
  return text(s);
}
function mutateContract(fn: (c: JsonObj) => void): string {
  const c = clone(CONTRACT);
  fn(c);
  return text(c);
}

class FakeStore implements ToolGateStore {
  reserve: ReserveOutcome | null = null;
  releaseResult = true;
  mark: ProofMarkOutcome | null = null;
  released: string[] = [];
  reserveCalls = 0;
  markCalls = 0;
  checkAndReserve(): ReserveOutcome {
    this.reserveCalls++;
    if (this.reserve) return this.reserve;
    return { outcome: "available", reservation_id: "res-1" };
  }
  releaseReservation(id: string): { confirmed: boolean } {
    this.released.push(id);
    return { confirmed: this.releaseResult };
  }
  commitReservation(): void {}
  markProof(): ProofMarkOutcome {
    this.markCalls++;
    return this.mark ?? { outcome: "marked" };
  }
}

test("gate-00 KAT snapshot decision vectors", () => {
  const cases: Array<[string, Partial<ToolGateInput>, string, number]> = [
    ["KAT-02 stale", { snapshot: mutateSnapshot((s) => {
      for (const k of ["key", "revocation", "breakers", "replay", "velocity"]) s[k].as_of = "2026-12-16T23:59:00Z";
      s.observed_at = "2026-12-16T23:59:00Z";
    }) }, "live_state_stale", 5],
    ["KAT-03 revoked key", { snapshot: mutateSnapshot((s) => { s.key.entries[0].status = "revoked"; }) }, "key_revoked", 6],
    ["KAT-04 breaker", { snapshot: mutateSnapshot((s) => { s.breakers.entries = [{ scope: "tool", target: "refund", active: true, effective_at: "2026-12-16T23:59:00Z" }]; }) }, "circuit_breaker_active", 7],
    ["KAT-05 spend cap", { snapshot: mutateSnapshot((s) => { s.velocity.windows[1].committed = 480; }) }, "spend_limit_exceeded", 10],
    ["KAT-07 missing revocation", { snapshot: mutateSnapshot((s) => { delete s.revocation; }) }, "live_state_missing", 5],
    ["KAT-11 grace valid", { snapshot: mutateSnapshot((s) => { s.key.entries[0].status = "grace"; s.key.entries[0].grace_until = "2026-12-17T00:01:00Z"; }) }, "allowed", 0],
    ["KAT-12 grace expired", { snapshot: mutateSnapshot((s) => { s.key.entries[0].status = "grace"; s.key.entries[0].grace_until = "2026-12-17T00:00:00Z"; }) }, "key_not_valid", 6],
    ["KAT-13 grace no end", { snapshot: mutateSnapshot((s) => { s.key.entries[0].status = "grace"; }) }, "key_not_valid", 6],
    ["KAT-14 epoch", { snapshot: mutateSnapshot((s) => { s.key.entries[0].epoch = 4; }) }, "key_epoch_mismatch", 6],
    ["KAT-21 revocation incomplete", { snapshot: mutateSnapshot((s) => { s.revocation.complete = false; }) }, "live_state_invalid", 5],
    ["KAT-22 breakers incomplete", { snapshot: mutateSnapshot((s) => { s.breakers.complete = false; }) }, "live_state_invalid", 5],
    ["KAT-23 auth revoked", { snapshot: mutateSnapshot((s) => { s.revocation.authorization_status = "revoked"; }) }, "authorization_revoked", 6],
    ["KAT-29 replay seen", { snapshot: mutateSnapshot((s) => { s.replay.status = "seen"; }) }, "proof_replayed", 8],
    ["KAT-30 missing replay", { snapshot: mutateSnapshot((s) => { delete s.replay; }) }, "live_state_missing", 5],
    ["KAT-31 stale revocation", { snapshot: mutateSnapshot((s) => { s.revocation.as_of = "2026-12-16T23:59:00Z"; }) }, "live_state_stale", 5],
    ["KAT-35 missing window", { snapshot: mutateSnapshot((s) => { s.velocity.windows.pop(); }) }, "live_state_missing", 5],
    ["KAT-41 breaker scope", { snapshot: mutateSnapshot((s) => { s.breakers.entries = [{ scope: "tenant", target: "x", active: true, effective_at: "2026-12-16T23:59:00Z" }]; }) }, "live_state_invalid", 5],
    ["KAT-44 extra member", { snapshot: mutateSnapshot((s) => { s.extra = 1; }) }, "live_state_invalid", 5],
    ["KAT-46 missing velocity", { snapshot: mutateSnapshot((s) => { delete s.velocity; }) }, "live_state_missing", 5],
    ["KAT-60 grace on active", { snapshot: mutateSnapshot((s) => { s.key.entries[0].grace_until = "2026-12-18T00:00:00Z"; }) }, "live_state_invalid", 5],
    ["KAT-62 negative balance", { snapshot: mutateSnapshot((s) => { s.velocity.windows[1].committed = -1; }) }, "live_state_invalid", 5],
    ["KAT-66 fractional calls", { snapshot: mutateSnapshot((s) => { s.velocity.windows[0].committed = 2.5; }) }, "live_state_invalid", 5],
  ];
  for (const [name, overrides, reason, failedStep] of cases) {
    const r = evaluateToolGate(baseInput(overrides));
    assert.equal(r.reason_code, reason, name);
    if (failedStep === 0) assert.equal(r.decision, "allow", name);
    else {
      assert.equal(r.decision, "deny", name);
      assert.deepEqual(r.receipt.checks.map((c) => c.result), buildExpectedChecks(failedStep), name);
      assert.equal(r.receipt.checks[failedStep - 1]!.reason_code, reason, name);
    }
  }
});

function buildExpectedChecks(failed: number): string[] {
  return Array.from({ length: 11 }, (_, i) => {
    const n = i + 1;
    return n < failed ? "pass" : n === failed ? "fail" : "not_run";
  });
}

test("gate-00 KAT view binding and validation vectors", () => {
  const cases: Array<[string, Partial<ToolGateInput>, string, number, string | null]> = [
    ["KAT-06 unknown constraint", { view: mutateView((v) => { v.constraints[1].constraint_type = "regex"; }) }, "unknown_constraint_type", 9, "a16a98c6f94251ac564826a6db83a6644a54897e54398268adc1dbef74792073"],
    ["KAT-15 expired", { view: mutateView((v) => { v.valid_until = NOW; }) }, "authorization_expired", 3, "08d9c685ff6dd57f1905c20e47b1039ac1f8c6e751ce302304b581bff5bcdf12"],
    ["KAT-16 not yet valid", { view: mutateView((v) => { v.valid_from = "2026-12-17T00:00:01Z"; }) }, "authorization_not_yet_valid", 3, "4726875781ec05362b078ff6dfb7df4fbf41e749ea4ea45944c3a7e44bcef4ef"],
    ["KAT-17 caller", { view: mutateView((v) => { v.caller = "agent:2"; }) }, "authorization_caller_mismatch", 3, "4357580e921a4c2c655f0c2b3aec1c4db3714a7301fe22e5dafebb79ec45d551"],
    ["KAT-18 audience", { view: mutateView((v) => { v.audience = "https://other.example"; }) }, "authorization_audience_mismatch", 3, "61d693940c7aff661557bb56d48f404c8b6a0821b0180c17ed4f5ca9662ddffa"],
    ["KAT-19 tool", { view: mutateView((v) => { v.tools = ["other"]; }) }, "tool_not_allowed", 3, "997d56a02aaea343dd1a4f61eb54549749ad50d70370f863f485e445e698c11f"],
    ["KAT-20 digest", { view: mutateView((v) => { v.call_digest = "0".repeat(64); }) }, "call_binding_mismatch", 3, "d21291316bca01334483268b5921728995ee433f21019f2a286ddb6c4cfd0627"],
    ["KAT-24 caller view only", { view: null, callerView: VIEW }, "authorization_view_invalid", 2, null],
    ["KAT-25 missing version", { view: mutateView((v) => { delete v.version; }) }, "authorization_view_invalid", 2, null],
    ["KAT-42 empty key refs", { view: mutateView((v) => { v.key_refs = []; }) }, "authorization_view_invalid", 2, null],
    ["KAT-45 extra view member", { view: mutateView((v) => { v.extra = 1; }) }, "authorization_view_invalid", 2, null],
    ["KAT-49 untrusted issuer", { view: mutateView((v) => { v.issuer = "https://untrusted.example"; }) }, "authorization_issuer_untrusted", 3, "f3bc9cc2d0d1dda16e24928bbc69bc887070788c202111663cecf9ac5e4477ed"],
    ["KAT-50 precedence step 3", { view: mutateView((v) => { v.caller = "agent:2"; v.valid_until = NOW; }) }, "authorization_caller_mismatch", 3, "b0205c3733bd6f4edbe28d54456a23cc402bec5bcc50630e2f848ff1d281f048"],
    ["KAT-61 missing call_digest", { view: mutateView((v) => { delete v.call_digest; }) }, "authorization_view_invalid", 2, null],
    ["KAT-63 inverted range", { view: mutateView((v) => { v.constraints[2].min = 100; v.constraints[2].max = 0; }) }, "authorization_view_invalid", 2, null],
    ["KAT-69 negative call limit", { view: mutateView((v) => { v.limits[0].limit = -1; }) }, "authorization_view_invalid", 2, null],
    ["KAT-74 negative spend limit", { view: mutateView((v) => { v.limits[1].limit = -1; }) }, "authorization_view_invalid", 2, null],
  ];
  for (const [name, overrides, reason, failedStep, viewSha] of cases) {
    const r = evaluateToolGate(baseInput(overrides));
    assert.equal(r.reason_code, reason, name);
    assert.equal(r.receipt.view_sha256, viewSha, name);
    assert.equal(r.decision, "deny", name);
    assert.equal(r.receipt.checks[failedStep - 1]!.reason_code, reason, name);
  }
});

test("gate-00 KAT call and contract vectors", () => {
  const KAT10 = mutateCall((c) => { delete c.arguments.reason; });
  const KAT27 = mutateCall((c) => { c.arguments.destination = "acct-2"; });
  const KAT32 = mutateCall((c) => { c.arguments.amount = 150; });
  const KAT33 = mutateCall((c) => { c.arguments.amount = "50"; });
  const KAT47 = mutateCall((c) => { c.arguments.amount = [50]; });
  const KAT48 = mutateCall((c) => { c.arguments.reason = "  "; });
  const KAT52 = mutateCall((c) => { delete c.arguments.reason; c.arguments.amount = 150; });
  const r1 = evaluateToolGate(baseInput({ ...KAT10 }));
  assert.equal(r1.reason_code, "missing_required_argument");
  assert.equal(r1.receipt.view_sha256, "3360b4d041f5be0969ecf588d9cb327a8b4194ec8248b56fcab579ecfd819132");
  const r2 = evaluateToolGate(baseInput({ ...KAT27 }));
  assert.equal(r2.reason_code, "unexpected_argument");
  assert.equal(r2.receipt.view_sha256, "e21d57bafa9ae8c7757bc98ec9b4040945a190dc018a5f89c94518e05ebe6a14");
  const r3 = evaluateToolGate(baseInput({ ...KAT32 }));
  assert.equal(r3.reason_code, "argument_constraint_failed");
  assert.equal(r3.receipt.view_sha256, "38f4c741db807239cac8588deee1e63c3fb4ca01523a6275f95ff4860b3bbe36");
  const r4 = evaluateToolGate(baseInput({ ...KAT33 }));
  assert.equal(r4.reason_code, "argument_type_mismatch");
  assert.equal(r4.receipt.view_sha256, "3d5d3fab06c80e31797d0ad414c91a7fcf549982264e1acb31f8e3d3a2cb5085");
  assert.equal(evaluateToolGate(baseInput({ ...KAT47 })).reason_code, "argument_type_mismatch");
  assert.equal(evaluateToolGate(baseInput({ ...KAT48 })).reason_code, "missing_required_argument");
  assert.equal(evaluateToolGate(baseInput({ ...KAT52 })).reason_code, "missing_required_argument");
  const rMal = evaluateToolGate(baseInput({ call: "{" }));
  assert.equal(rMal.reason_code, "call_malformed");
  assert.deepEqual(rMal.receipt.call_binding, { tool: null, caller: null, audience: null, call_digest: null });
});

test("gate-00 KAT contract, limits, and audit vectors", () => {
  assert.equal(evaluateToolGate(baseInput({ contract: null })).reason_code, "unregistered_tool_contract");
  const r37 = evaluateToolGate(baseInput({ contract: mutateContract((c) => { c.constraint_set.version = "2"; }) }));
  assert.equal(r37.reason_code, "contract_invalid");
  assert.equal(r37.receipt.contract_id, "refund-v1");
  const r43 = evaluateToolGate(baseInput({ contract: mutateContract((c) => { c.limits = []; }) }));
  assert.equal(r43.reason_code, "contract_invalid");
  const r34 = evaluateToolGate(baseInput({ contract: mutateContract((c) => { c.extractors[0].type = "object"; }) }));
  assert.equal(r34.reason_code, "unknown_extractor");
  const r64 = evaluateToolGate(baseInput({ contract: mutateContract((c) => {
    c.allowed_paths.push("arguments.__proto__");
    c.extractors.push({ path: "arguments.__proto__", type: "string" });
  }) }));
  assert.equal(r64.reason_code, "contract_invalid");
  assert.equal(r64.receipt.contract_id, "refund-v1");
  const k28 = mutateCall((c) => { c.arguments.currency = "EUR"; });
  const v28 = clone(k28.view);
  v28.constraints[0].value = "EUR";
  assert.equal(
    evaluateToolGate(baseInput({ call: k28.call, view: text(v28) })).reason_code,
    "spend_unit_mismatch"
  );
  const r73view = mutateView((v) => { v.limits[0].limit = 0; });
  const r73snap = mutateSnapshot((s) => { s.velocity.windows[0].committed = 0; s.velocity.windows[0].reserved = 0; });
  const r73 = evaluateToolGate(baseInput({ view: r73view, snapshot: r73snap }));
  assert.equal(r73.reason_code, "call_rate_exceeded");
  assert.equal(r73.receipt.reservation, null);
  assert.equal(r73.receipt.view_sha256, "b5f6cc454a98f8e2be344b05984eedbf18f8768c3ba898f1c7788f7ae077a955");
  const r53 = evaluateToolGate(baseInput({ snapshot: mutateSnapshot((s) => {
    s.velocity.windows[0].committed = 10; s.velocity.windows[1].committed = 480;
  }) }));
  assert.equal(r53.reason_code, "call_rate_exceeded");
  assert.equal(r53.receipt.reservation, null);
  const r26 = evaluateToolGate(baseInput({ disposition: "audit_only" }));
  assert.equal(r26.decision, "allow");
  assert.equal(r26.receipt.action_taken, "forwarded");
  assert.equal(r26.receipt.reservation, null);
  const stale = mutateSnapshot((s) => {
    for (const k of ["key", "revocation", "breakers", "replay", "velocity"]) s[k].as_of = "2026-12-16T23:59:00Z";
    s.observed_at = "2026-12-16T23:59:00Z";
  });
  const r08 = evaluateToolGate(baseInput({ disposition: "audit_only", snapshot: stale }));
  assert.equal(r08.decision, "deny");
  assert.equal(r08.receipt.action_taken, "forwarded");
  assert.equal(r08.receipt.reservation, null);
});

test("gate-00 KAT reservation, replay, and effect vectors", () => {
  // KAT-55 pre-dispatch failure, release confirmed.
  const s55 = new FakeStore();
  const r55 = evaluateToolGate(baseInput({ store: s55, dispatch: () => ({ status: "pre_dispatch_failure" }) }));
  assert.equal(r55.decision, "allow");
  assert.equal(r55.reason_code, "allowed");
  assert.equal(r55.receipt.reservation?.state, "released");
  assert.equal(r55.receipt.action_taken, "forwarded");
  assert.equal(r55.dispatch, false);
  // Unconfirmed release records committed.
  const s55b = new FakeStore();
  s55b.releaseResult = false;
  const r55b = evaluateToolGate(baseInput({ store: s55b, dispatch: () => ({ status: "pre_dispatch_failure" }) }));
  assert.equal(r55b.receipt.reservation?.state, "committed");

  // KAT-56 unknown dispatch outcome / TTL expiry -> committed.
  const r56 = evaluateToolGate(baseInput({ dispatch: () => ({ status: "unknown" }) }));
  assert.equal(r56.decision, "allow");
  assert.equal(r56.receipt.reservation?.state, "committed");
  const r56b = evaluateToolGate(baseInput({ dispatch: () => ({ status: "expired" }) }));
  assert.equal(r56b.decision, "allow");
  assert.equal(r56b.receipt.reservation?.state, "committed");

  // KAT-58 confirmed no reservation created.
  const s58 = new FakeStore();
  s58.reserve = { outcome: "failure", creation: "none" };
  const r58 = evaluateToolGate(baseInput({ store: s58 }));
  assert.equal(r58.reason_code, "velocity_reservation_failed");
  assert.equal(r58.receipt.reservation, null);
  assert.equal(r58.dispatch, false);

  // KAT-77 unknown creation -> committed.
  const s77 = new FakeStore();
  s77.reserve = { outcome: "unknown", creation: "unknown" };
  const r77 = evaluateToolGate(baseInput({ store: s77 }));
  assert.equal(r77.reason_code, "velocity_reservation_failed");
  assert.equal(r77.receipt.reservation?.state, "committed");
  assert.equal(r77.receipt.checks[9]!.result, "fail");
  assert.equal(r77.receipt.checks[10]!.result, "not_run");

  // KAT-65 / KAT-68 / KAT-75 step 11 mark outcomes release reservation.
  for (const [mark, reason] of [
    [{ outcome: "failure" }, "replay_consume_failed"],
    [{ outcome: "unknown" }, "replay_consume_failed"],
    [{ outcome: "already_consumed" }, "proof_replayed"],
  ] as const) {
    const s = new FakeStore();
    s.mark = mark;
    const r = evaluateToolGate(baseInput({ store: s }));
    assert.equal(r.reason_code, reason);
    assert.equal(r.receipt.reservation?.state, "released");
    assert.equal(r.receipt.checks[10]!.result, "fail");
  }

  // KAT-70 atomic reserve finds exhausted.
  const s70 = new FakeStore();
  s70.reserve = { outcome: "exhausted", limit_ids: ["call-60"] };
  const r70 = evaluateToolGate(baseInput({ store: s70 }));
  assert.equal(r70.reason_code, "call_rate_exceeded");
  assert.equal(r70.receipt.reservation, null);
  assert.equal(r70.receipt.checks[9]!.reason_code, "call_rate_exceeded");

  // KAT-79 no-limit allow performs no step 10 store op.
  const s79 = new FakeStore();
  const v79 = mutateView((v) => { v.limits = []; });
  const snap79 = mutateSnapshot((s) => { s.velocity.windows = []; });
  const r79 = evaluateToolGate(baseInput({ store: s79, view: v79, snapshot: snap79 }));
  assert.equal(r79.decision, "allow");
  assert.equal(r79.receipt.reservation, null);
  assert.equal(s79.reserveCalls, 0);
  assert.equal(r79.receipt.view_sha256, "3b6664e35d1cce5111c9b57022f97848d30a47000dbb65f1ce2556b81ef16a5a");

  // KAT-80 no-limit allow with definite pre-dispatch failure: same receipt facts as KAT-79.
  const s80 = new FakeStore();
  const r80 = evaluateToolGate(baseInput({
    store: s80,
    view: v79,
    snapshot: snap79,
    dispatch: () => ({ status: "pre_dispatch_failure" }),
  }));
  assert.equal(r80.decision, "allow");
  assert.equal(r80.reason_code, "allowed");
  assert.equal(r80.receipt.action_taken, "forwarded");
  assert.equal(r80.receipt.reservation, null);
  assert.equal(r80.receipt.view_sha256, "3b6664e35d1cce5111c9b57022f97848d30a47000dbb65f1ce2556b81ef16a5a");
  assert.equal(r80.dispatch, false);
  assert.equal(s80.reserveCalls, 0);
  assert.equal(s80.markCalls, 1);
  assert.deepEqual(s80.released, []);

  // KAT-76 / KAT-78 caller snapshot and view beside provider are ignored.
  const r76 = evaluateToolGate(baseInput({ callerSnapshot: "{}" , callerView: "{}" }));
  assert.equal(r76.decision, "allow");
  assert.equal(r76.receipt.view_sha256, "819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348");
  assert.deepEqual(r76.receipt.state, parseStrictJson(SNAPSHOT));
});

test("gate-00 KAT-09 child window, KAT-57 rerun, KAT-72 isolation", () => {
  const v09 = mutateView((v) => {
    v.limits[0].limit = 10; // unchanged limit, committed becomes 10 in snapshot
    v.limits.push({ id: "call-10", kind: "calls", limit: 2, window_seconds: 10 });
  });
  const s09 = mutateSnapshot((s) => {
    s.velocity.windows[0].committed = 10;
    s.velocity.windows.push({ committed: 0, id: "call-10", kind: "calls", reserved: 0 });
  });
  const r09 = evaluateToolGate(baseInput({ view: v09, snapshot: s09 }));
  assert.equal(r09.reason_code, "call_rate_exceeded");
  assert.equal(r09.receipt.view_sha256, "18444f5a78243d982687275e1454fa0fcf318ea8486d1d92bbe5bebc2dba65b0");
  assert.equal(r09.receipt.reservation, null);

  const store57 = new InMemoryToolGateStore();
  const first = evaluateToolGate(baseInput({ store: store57, dispatch: () => ({ status: "expired" }) }));
  assert.equal(first.decision, "allow");
  assert.equal(first.receipt.reservation?.state, "committed");
  const snap57 = mutateSnapshot((s) => {
    s.observed_at = "2026-12-17T00:00:30Z";
    for (const k of ["key", "revocation", "breakers", "replay", "velocity"]) s[k].as_of = "2026-12-17T00:00:30Z";
    s.replay.status = "seen";
    s.velocity.windows[0].committed = 3;
    s.velocity.windows[1].committed = 200;
  });
  const rerun = evaluateToolGate(baseInput({
    store: store57,
    evaluationTime: "2026-12-17T00:00:30Z",
    snapshot: snap57,
  }));
  assert.equal(rerun.decision, "deny");
  assert.equal(rerun.reason_code, "proof_replayed");
  assert.equal(rerun.receipt.checks[7]!.result, "fail");
  assert.equal(rerun.receipt.checks[8]!.result, "not_run");
  assert.equal(rerun.receipt.reservation, null);

  const k72 = mutateCall((c) => { c.arguments.amount = "50"; });
  const v72 = clone(VIEW);
  v72.call_digest = canonicalDigest(clone(k72.call));
  v72.constraints = v72.constraints.filter((c: JsonObj) => c.path !== "arguments.amount");
  const c72 = mutateContract((c) => { c.extractors[0].type = "string"; });
  const r72 = evaluateToolGate(baseInput({ call: k72.call, view: text(v72), contract: c72 }));
  assert.equal(r72.reason_code, "argument_type_mismatch");
  assert.equal(r72.receipt.contract_id, "refund-v1");
  assert.equal(r72.receipt.view_sha256, "63f37f7cf8848ef5d92cdf6de5aa2386222e3bd9427030b8fdb58a589cd31a51");
  const r67 = evaluateToolGate(baseInput({ call: k72.call, view: k72.view, contract: c72 }));
  assert.equal(r67.reason_code, "argument_type_mismatch");
});

test("gate-00 strict parsing and invalid inputs fail closed", () => {
  assert.equal(evaluateToolGate(baseInput({ call: "\ufeff" + CALL })).reason_code, "call_malformed");
  const rDup = evaluateToolGate(baseInput({ call: CALL.replace('"tool":"refund"', '"tool":"refund","tool":"refund"') }));
  assert.equal(rDup.reason_code, "call_malformed");
  const escDup = CALL.replace('"tool":"refund"', '"tool":"refund","\\u0074ool":"refund"');
  assert.equal(evaluateToolGate(baseInput({ call: escDup })).reason_code, "call_malformed");
  assert.equal(evaluateToolGate(baseInput({ call: "9007199254740993" })).reason_code, "call_malformed");
  assert.equal(evaluateToolGate(baseInput({ call: CALL + " " })).decision, "allow");
  assert.throws(() => evaluateToolGate(baseInput({ config: "{}" })));
  assert.throws(() => evaluateToolGate(baseInput({ evaluationTime: "2026-12-17T00:00:00+00:00" })));
  assert.throws(() => evaluateToolGate(baseInput({ disposition: "nope" as never })));
});

test("gate-00 evaluateToolGateAsync matches sync path over an async store", async () => {
  const inner = new InMemoryToolGateStore();
  const asyncStore: AsyncToolGateStore = {
    async checkAndReserve(req) {
      return inner.checkAndReserve(req);
    },
    async releaseReservation(id, at) {
      return inner.releaseReservation(id, at);
    },
    async commitReservation(id, at) {
      inner.commitReservation(id, at);
    },
    async markProof(id, at) {
      return inner.markProof(id, at);
    },
  };
  const input = { ...baseInput(), store: asyncStore };
  const first = await evaluateToolGateAsync(input);
  assert.equal(first.decision, "allow");
  assert.equal(first.reason_code, "allowed");
  assert.equal(first.receipt.reservation?.state, "committed");

  const replay = await evaluateToolGateAsync(input);
  assert.equal(replay.decision, "deny");
  assert.equal(replay.reason_code, "proof_replayed");
  assert.equal(replay.receipt.checks[10]?.reason_code, "proof_replayed");
});
