# @cxp-js/gate

**One sentence:** check every AI-agent tool call against a signed, single-use permission before it runs — and issue a signed receipt either way.

Authorization gate for [CXP (Cryptographic eXecution Profile)](https://cxp.dev) —
an open, zero-custody authorization profile and execution-receipt layer for MCP
tool calls, AI agents, and production API/infrastructure mutations — and the
reference implementation of [CXP-001](https://cxp.dev/spec/cxp-001).

It turns a probabilistic prompt guardrail into a deterministic check: every
execution carries a signed mandate, every delegation narrows its parent, spend
and call velocity are accumulated across a window, and the outcome is a
hybrid-signed [CXP-001](https://cxp.dev/spec/cxp-001) execution receipt.

Zero third-party runtime dependencies (`@cxp-js/canonicalize` and `@cxp-js/sign`
only). Node.js 22+.

## Which CXP package do I need?

| You want to… | Install |
|---|---|
| Guard an AI agent / MCP server / framework tool in one line | `@cxp-js/adapters` (TS) · `cxp-py` (Python) |
| Enforce + audit mandates, delegation, spend caps, receipts (the decision engine) | `@cxp-js/gate` |
| Wrap an existing MCP server / run the 10-second demo | `@cxp-js/cli` (TS) · `cxp-py` (Python) |
| Sign machine principals hybrid (ECDSA P-256 + ML-DSA) | `@cxp-js/sign` |
| Canonicalize JSON deterministically (RFC 8785) | `@cxp-js/canonicalize` |
| Append receipts to a tamper-evident ledger | `@cxp-js/merkle` |
| Verify receipts / ledgers / webhooks offline | `@cxp-js/verify` |
| Share replay + spend state across replicas (Redis / Postgres) | `@cxp-js/gate-store` |

**Everything is zero third-party runtime dependencies.** The npm packages
depend only on same-version `@cxp-js/*` siblings (most on none at all); `cxp-py`
depends on nothing but the Python standard library. Full docs:
<https://cxp.dev/docs> · playground: <https://cxp.dev> · source: <https://github.com/cxp-oss/cxp>.

```bash
npm install @cxp-js/gate
```

## Protect a tool in 30 seconds

Point your existing agent at the gate instead of the upstream target — start in
`audit` mode and flip to `enforce` when you are ready to fail closed:

```bash
npx -y @cxp-js/gate install
npx -y @cxp-js/gate protect --target http://localhost:3000 --mode audit
```

Or wrap a single handler in one line (`@cxp-js/adapters` is the one-line guard facade over `@cxp-js/gate`; use `gate` directly for the low-level `evaluateGate` / gate-00 envelope):

```js
import { createMcpGateMiddleware } from "@cxp-js/adapters";
const handler = createMcpGateMiddleware(gateOptions).wrap(myJsonRpcHandler);
```

`npx cxp-gate --help` lists every mode: `install`, `protect`, `gateway`, `proxy`,
`stdio`, `sidecar`, `init-policies`, and `evaluate`.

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
  amount, window spend, call count, TTL and quorum flag. `window_seconds` is
  positive and a child cannot shorten the velocity window below its parent's,
  so spend history cannot be erased. Widening fails closed at every hop, not
  just the first.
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

`npx cxp-gate --help` lists every command: `install` and `protect` (the quick
path above), `gateway` (single-process unified gateway), `proxy` (MCP Streamable
HTTP / REST admission gate), `stdio` (wrap a local MCP server), `sidecar`
(outbound signing for multi-hop attenuation), `init-policies`, and `evaluate`.

`install` scaffolds local, zero-custody configuration — idempotent and safe to
run again — and writes four files: `cxp.identity.json` (private keys stay on this
machine and are never transmitted), `cxp-principals.json`, `cxp-policies.json`,
and `cxp.gateway.json`. Add `--from-tools tools-list.json` to infer fail-closed
policies from an MCP `tools/list` export.

`protect` points an existing MCP or HTTP agent at the gateway instead of the
upstream target. Start in `audit` mode: traffic is forwarded while every
would-block finding is recorded in `GET /_cxp/blast-radius` and every decision is
stamped as a signed receipt. Switch to `--mode enforce` to fail closed on
unauthorized or over-cap calls, or `--mode lockdown` to deny all execution
immediately (including valid in-flight mandates) during an incident.

For multi-replica deployments, share replay and spend-velocity state through
`@cxp-js/gate-store` (Redis or PostgreSQL, zero third-party dependencies):

```bash
npm install @cxp-js/gate-store
cxp-gate protect --target http://localhost:3000 --mode enforce \
  --redis-url redis://localhost:6379/0
# or: --postgres-url postgres://user:pass@localhost:5432/cxp
```

`CXP_REDIS_URL` and `CXP_POSTGRES_URL` are accepted as environment equivalents.

## Gate-00 tool-call evaluator

The gate-00 decision envelope is exported directly from `@cxp-js/gate`:

```ts
import { evaluateToolGateAsync, InMemoryToolGateStore } from "@cxp-js/gate";

const decision = await evaluateToolGateAsync({
  call,
  view,
  contract,
  snapshot,
  config,
  evaluationTime,
  store: new InMemoryToolGateStore(), // or an @cxp-js/gate-store toolGateStore
});

decision.decision; // "allow" | "deny"
decision.reasonCode; // e.g. "spend_limit_exceeded"
decision.receipt; // tamper-evident gate-00 receipt
```

The synchronous `evaluateToolGate` accepts a synchronous `ToolGateStore`;
`evaluateToolGateAsync` accepts the async reservation/proof-mark store used by
`@cxp-js/gate-store`.

## Verify the receipt elsewhere

```js
import { verifyExecutionReceipt } from "@cxp-js/gate";
verifyExecutionReceipt(result.receipt, gate.publicKey).valid; // => true
```

For offline forensic verification of receipts and Merkle ledgers, use
`@cxp-js/verify`.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/canonicalize`, `@cxp-js/sign`, `@cxp-js/merkle`, `@cxp-js/gate-store`, `@cxp-js/verify`
- Python counterpart: `cxp-py`

- [Changelog](https://github.com/cxp-oss/cxp/blob/main/CHANGELOG.md) · Latest: 0.5.0

## Supply-chain guarantees

- **Zero third-party runtime dependencies.** The npm `Dependencies` tab on this
  page is the proof: `@cxp-js/*` packages declare only same-version siblings
  (most declare none at all); `cxp-py` declares `dependencies = []`. The gate is
  checked in CI by
  [`scripts/check-zero-deps.sh`](https://github.com/cxp-oss/cxp/blob/main/scripts/check-zero-deps.sh).
- **Verified builds, not uploaded tarballs.** Every release is built and signed
  **in CI**: npm packages are published with [Sigstore OIDC
  provenance](https://www.npmjs.com/package/@cxp-js/gate) (`npm audit
  signatures`), PyPI via [trusted publishing with PEP 740
  attestations](https://pypi.org/project/cxp-py/). No workstation upload.
- **Known-answer tested.** The shipped bytes are the exact bytes exercised by 80
  cross-language KATs and 14 adversarial attack suites in the source repo — no
  compiler sits between the tested code and the published artifact
  (JavaScript is emitted by Node's own `module.stripTypeScriptTypes`).
- **Deterministic reproducibility.** Canonicalization, signing, and receipt
  commitment all derive from RFC 8785 (JCS); ambiguous input fails closed on
  every supported runtime.

Independent verification: `npm audit signatures` (npm) · the "Provenance" line
on the PyPI API (PEP 740) · `pip download cxp-py --no-deps` to confirm an empty
`Requires-Dist`.

MIT licensed.
