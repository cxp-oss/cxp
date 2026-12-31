import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import {
  canonicalDigest,
  evaluateToolGate,
  InMemoryToolGateStore,
  parseStrictJson,
  type GateDispatchOutcome,
  type ProofMarkOutcome,
  type ReserveOutcome,
  type ToolGateInput,
  type ToolGateStore,
} from "../src/index.ts";

const FIXTURE_DIR = join(import.meta.dirname, "..", "..", "..", "specs", "conformance", "gate-00");

type JsonObj = Record<string, any>;

interface BaseDoc {
  readonly config: string;
  readonly call: string;
  readonly view: string;
  readonly contract: string;
  readonly snapshot: string;
  readonly now: string;
}

interface Mutation {
  readonly op: string;
  readonly target?: string;
  readonly path?: Array<string | number>;
  readonly value?: unknown;
  readonly key?: string;
  readonly equals?: unknown;
}

interface Step {
  readonly mutations?: readonly Mutation[];
  readonly input?: Record<string, unknown>;
  readonly dispatch?: GateDispatchOutcome;
  readonly expected: Record<string, any>;
}

interface Vector {
  readonly id: string;
  readonly description?: string;
  readonly store?: Record<string, any>;
  readonly mutations?: readonly Mutation[];
  readonly input?: Record<string, unknown>;
  readonly dispatch?: GateDispatchOutcome;
  readonly steps?: readonly Step[];
  readonly expected?: Record<string, any>;
}

const BASE: BaseDoc = JSON.parse(readFileSync(join(FIXTURE_DIR, "base.json"), "utf8"));
const text = (value: unknown): string => JSON.stringify(value);

function cloneDocs(): Record<string, JsonObj> {
  return {
    call: JSON.parse(BASE.call) as JsonObj,
    view: JSON.parse(BASE.view) as JsonObj,
    contract: JSON.parse(BASE.contract) as JsonObj,
    snapshot: JSON.parse(BASE.snapshot) as JsonObj,
  };
}

function applyMutations(docs: Record<string, JsonObj>, mutations: readonly Mutation[] = []): void {
  for (const m of mutations) {
    if (m.op === "sync_call_digest") {
      docs.view.call_digest = canonicalDigest(docs.call);
      continue;
    }
    const root = docs[m.target!];
    const path = m.path ?? [];
    let parent: any = root;
    for (let i = 0; i < path.length - 1; i++) parent = parent[path[i]!];
    const leaf = path[path.length - 1]!;
    if (m.op === "set") parent[leaf] = structuredClone(m.value);
    else if (m.op === "delete") delete parent[leaf];
    else if (m.op === "push") parent[leaf].push(structuredClone(m.value));
    else if (m.op === "pop") parent[leaf].pop();
    else if (m.op === "filter") {
      const arr: any[] = parent[leaf];
      for (let i = arr.length - 1; i >= 0; i--) {
        if (arr[i]?.[m.key!] === m.equals) arr.splice(i, 1);
      }
    } else throw new Error(`unknown mutation op: ${m.op}`);
  }
}

function resolveValue(value: unknown, docs: Record<string, JsonObj>): unknown {
  if (value === null) return null;
  if (typeof value === "object" && value !== null && "ref" in value) {
    return text(docs[(value as { ref: string }).ref]);
  }
  return value;
}

function buildInput(docs: Record<string, JsonObj>, overrides: Record<string, unknown> = {}): ToolGateInput {
  const input: Record<string, any> = {
    call: text(docs.call),
    view: text(docs.view),
    contract: text(docs.contract),
    snapshot: text(docs.snapshot),
    config: BASE.config,
    evaluationTime: BASE.now,
    disposition: "enforce",
  };
  const map: Record<string, string> = {
    call: "call",
    view: "view",
    contract: "contract",
    snapshot: "snapshot",
    config: "config",
    evaluation_time: "evaluationTime",
    disposition: "disposition",
    caller_view: "callerView",
    caller_snapshot: "callerSnapshot",
  };
  for (const [key, value] of Object.entries(overrides)) {
    const target = map[key];
    if (!target) throw new Error(`unknown input override: ${key}`);
    input[target] = resolveValue(value, docs);
  }
  return input as ToolGateInput;
}

class FakeStore implements ToolGateStore {
  reserve: ReserveOutcome | null;
  releaseResult: boolean;
  mark: ProofMarkOutcome | null;
  released: string[] = [];
  reserveCalls = 0;
  markCalls = 0;

  constructor(spec: Record<string, any> = {}) {
    this.reserve = spec.reserve ?? null;
    this.releaseResult = spec.release_confirmed ?? true;
    this.mark = spec.mark ?? null;
  }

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

function makeStore(spec?: Record<string, any>): ToolGateStore {
  if (spec?.kind === "fake") return new FakeStore(spec);
  return new InMemoryToolGateStore();
}

function buildExpectedChecks(failed: number): string[] {
  return Array.from({ length: 11 }, (_, i) => {
    const n = i + 1;
    return n < failed ? "pass" : n === failed ? "fail" : "not_run";
  });
}

function assertExpected(
  result: Awaited<ReturnType<typeof evaluateToolGate>>,
  expected: Record<string, any>,
  docs: Record<string, JsonObj>,
  store: ToolGateStore | undefined
): void {
  if (expected.decision !== undefined) assert.equal(result.decision, expected.decision);
  if (expected.reason_code !== undefined) assert.equal(result.reason_code, expected.reason_code);
  if (expected.action_taken !== undefined) assert.equal(result.receipt.action_taken, expected.action_taken);
  if (expected.dispatch !== undefined) assert.equal(result.dispatch, expected.dispatch);
  if ("view_sha256" in expected) assert.equal(result.receipt.view_sha256, expected.view_sha256);
  if ("contract_id" in expected) assert.equal(result.receipt.contract_id, expected.contract_id);
  if ("call_binding" in expected) assert.deepEqual(result.receipt.call_binding, expected.call_binding);
  if ("reservation_state" in expected) {
    if (expected.reservation_state === null) assert.equal(result.receipt.reservation, null);
    else assert.equal(result.receipt.reservation?.state, expected.reservation_state);
  }
  if (expected.failed_step !== undefined) {
    const failed = expected.failed_step as number;
    assert.deepEqual(result.receipt.checks.map((c) => c.result), buildExpectedChecks(failed));
    assert.equal(result.receipt.checks[failed - 1]!.reason_code, expected.reason_code);
  }
  if (expected.all_checks_pass) {
    assert.equal(result.receipt.checks.length, 11);
    assert.ok(result.receipt.checks.every((c) => c.result === "pass" && c.reason_code === null));
  }
  if (expected.state_matches_snapshot) {
    assert.deepEqual(result.receipt.state, parseStrictJson(text(docs.snapshot)));
  }
  if (expected.state_null) assert.equal(result.receipt.state, null);
  if (expected.store) {
    assert.ok(store instanceof FakeStore);
    const stats = expected.store;
    if (stats.reserve_calls !== undefined) assert.equal(store.reserveCalls, stats.reserve_calls);
    if (stats.mark_calls !== undefined) assert.equal(store.markCalls, stats.mark_calls);
    if (stats.released !== undefined) assert.deepEqual(store.released, stats.released);
  }
}

function runStep(step: Step, store: ToolGateStore): void {
  const docs = cloneDocs();
  applyMutations(docs, step.mutations);
  const input: Record<string, any> = {
    ...buildInput(docs, step.input),
    store,
  };
  if (step.dispatch) {
    const dispatchOutcome = step.dispatch;
    input.dispatch = () => dispatchOutcome;
  }
  if (step.expected.expect_error) {
    assert.throws(() => evaluateToolGate(input as ToolGateInput));
    return;
  }
  const result = evaluateToolGate(input as ToolGateInput);
  assertExpected(result, step.expected, docs, store);
}

test("gate-00 shared conformance fixtures", () => {
  const files = readdirSync(FIXTURE_DIR)
    .filter((name) => name.endsWith(".json") && name !== "base.json")
    .sort();
  assert.ok(files.length >= 5);
  for (const file of files) {
    const doc = JSON.parse(readFileSync(join(FIXTURE_DIR, file), "utf8")) as { vectors: Vector[] };
    for (const vector of doc.vectors) {
      const store = makeStore(vector.store);
      if (vector.steps) {
        for (const step of vector.steps) {
          try {
            runStep(step, store);
          } catch (err) {
            throw new Error(`${file} ${vector.id}: ${(err as Error).message}`, { cause: err });
          }
        }
      } else {
        const step: Step = {
          mutations: vector.mutations,
          input: vector.input,
          dispatch: vector.dispatch,
          expected: vector.expected ?? {},
        };
        try {
          runStep(step, store);
        } catch (err) {
          throw new Error(`${file} ${vector.id}: ${(err as Error).message}`, { cause: err });
        }
      }
    }
  }
});
