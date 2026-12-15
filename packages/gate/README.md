# @cxp-js/gate

Authorization gate for [CXP (Cryptographic eXecution Profile)](https://cxp.dev) —
an open, zero-custody authorization profile and execution-receipt layer for MCP
tool calls, AI agents, and production API/infrastructure mutations — and the
reference implementation of [CXP-001](https://cxp.dev/specs/cxp-001).

It turns a probabilistic prompt guardrail into a deterministic check: every
execution carries a signed mandate, every delegation narrows its parent, spend
and call velocity are accumulated across a window, and the outcome is a
hybrid-signed [CXP-001](https://cxp.dev/specs/cxp-001) execution receipt.

Zero third-party runtime dependencies (`@cxp-js/canonicalize` and `@cxp-js/sign`
only). Node.js 22+.

```bash
npm install @cxp-js/gate
npx cxp-gate --help   # proxy, stdio bridge and sidecar modes
```

## Worked example

A human caps what an agent may do; the agent signs a single-use mandate; the gate
decides and issues a receipt.

```js
import { generateKeyPair } from "@cxp-js/sign";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGate,
  publicKeyToPrincipalEntry,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
} from "@cxp-js/gate";

// Human approvers are ecdsa-p256 and hardware-bound; machine principals are hybrid.
const human = generateKeyPair({ kid: "human:alice" });
const machine = { alg: "hybrid-ecdsa-p256-mldsa65" };
const agent = generateKeyPair({ kid: "agent:planner", ...machine });
const gate = generateKeyPair({ kid: "gate:eu-1", ...machine });

const directory = {
  v: "1.0",
  issuer: "https://acme.example",
  updated_at: "2026-12-14T00:00:00Z",
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gate.publicKey, "witness"),
  ],
};

const grant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: {
    allowed_tools: ["issue_refund", "lookup_order"],
    allowed_envs: ["staging"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 5,
    window_seconds: 300,
    require_human_quorum: false,
  },
});

const call = {
  jsonrpc: "2.0",
  id: "req-101",
  method: "tools/call",
  params: {
    name: "issue_refund",
    arguments: { order_id: "ord_9912", amount_usd: 120, env: "staging" },
  },
};

const result = evaluateGate({
  payload: call,
  mandate: createExecutionMandate(agent.privateKey, call, { delegationChain: [grant] }),
  directory,
  gatePrivateKey: gate.privateKey,
  velocityTracker: new InMemoryVelocityTracker(),
  nonceStore: new InMemoryNonceStore(),
});

result.allowed;       // true
result.decision;      // "ALLOW"
result.reason;        // "authorized_delegation"
result.receipt;       // hybrid-signed CXP-001 receipt
result.receiptSha256; // the byte-exact record to log or publish
```

Change `amount_usd` to `50000` and the same call returns `allowed: false` with a
denial reason instead of executing.

## What the gate enforces

- **Signature and principal class.** Machine principals and witnesses must be
  hybrid (ECDSA P-256 + ML-DSA-65); a hardware-bound human approver may be
  `ecdsa-p256`. Single-signature machine keys are rejected, and a chain
  containing a hybrid hop cannot downgrade to a single-signature hop.
- **Strict monotonic delegation.** `child_scope ⊆ parent_scope` for tools, envs,
  amount, window spend, call count, TTL and quorum flag. Widening fails closed at
  every hop, not just the first.
- **Replay resistance.** Mandate nonces are single-use; consumption is atomic, so
  a concurrent replay cannot both pass.
- **Velocity and spend.** Aggregate calls and dollars are counted per window, so
  a burst of individually legal calls cannot exceed the cap.
- **Circuit breakers.** A rule can block a principal class or tool within
  seconds, including keys that were valid when the mandate was signed.
- **Key epochs.** Directory entries carry `not_before` / `not_after` / revocation
  state; a stale or rotated key is refused.
- **Argument constraints.** Optional server-bound tool policy contracts extract
  and validate the real mutation (CXP-001), so an injected `env` or amount in the
  arguments cannot slip past a scope check that only looked at the tool name.
  Contracts inferred from MCP schemas include fail-closed policy packs for
  payments, SQL/warehouses, cloud IAM/infra, and CRM bulk operations. The SQL
  pack enforces a comment-normalized read-only allowlist (`SELECT`/`WITH` with
  no DML/DDL, including mutations hidden inside CTEs), IAM blocks wildcard
  privilege escalation with a positive argument shape, and CRM bulk operations
  require an explicit record limit. Contract lookup trims and case-folds tool
  names so a whitespace or case variant cannot bypass an inferred policy.

Fail closed always: unknown algorithm, unknown principal, missing policy, expired
mandate, unreadable receipt all resolve to denial.

## CLI

```bash
cxp-gate --help
```

Modes include a JSON HTTP proxy in front of an upstream API, a stdio bridge for
MCP servers, and an audit-only sidecar.

## Verify the receipt elsewhere

```js
import { verifyExecutionReceipt } from "@cxp-js/gate";
verifyExecutionReceipt(result.receipt, gate.publicKey).valid; // => true
```

For offline forensic verification of receipts and Merkle ledgers, use
`@cxp-js/verify`.

## Links

- Wire specification: [CXP-001](https://cxp.dev/specs/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/canonicalize`, `@cxp-js/sign`, `@cxp-js/merkle`, `@cxp-js/verify`
- Python counterpart: `cxp-py`

MIT licensed.
