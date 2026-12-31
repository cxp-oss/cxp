# `@cxp-js/gate-store`

**One sentence:** share nonce and spend-limit state across processes so a replayed call or rapid-fire spend loop is blocked everywhere at once.

Distributed, atomic nonce and spend-velocity stores for `@cxp-js/gate`.

Both backends speak the database wire protocol directly over `node:net` / `node:tls`
with **zero third-party runtime dependencies**:

- **Redis (RESP)** — replay protection with `SET ... PX ... NX`; velocity
  check-and-reserve in a single Lua `EVAL`.
- **PostgreSQL (v3)** — replay protection with one
  `INSERT ... ON CONFLICT DO UPDATE ... RETURNING`; velocity check-and-reserve in
  a transaction guarded by a per-bucket `pg_advisory_xact_lock`.

Both backends also implement `AsyncToolGateStore` for the gate-00 tool-call
evaluator (`@cxp-js/gate`): multi-limit reservation with TTL, release, commit,
and single-use proof marks (`markProof`). Redis executes each operation in a
Lua `EVAL`; PostgreSQL serializes the tool-gate store under one transaction-scoped
`pg_advisory_xact_lock`.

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

## Install

```sh
npm install @cxp-js/gate @cxp-js/gate-store
```

Then point the CLI at your Redis or PostgreSQL to share replay and velocity state
across replicas:

```sh
# Redis
npx @cxp-js/gate protect --target http://127.0.0.1:3000 --mode enforce \
  --redis-url redis://localhost:6379/0

# PostgreSQL
npx @cxp-js/gate protect --target http://127.0.0.1:3000 --mode enforce \
  --postgres-url postgres://user:pass@localhost:5432/cxp
```

`CXP_REDIS_URL` and `CXP_POSTGRES_URL` are accepted as environment equivalents.
Specify at most one backend.

## Use programmatically

```ts
import { createRedisStores } from "@cxp-js/gate-store";
import { createUnifiedGatewayServer, evaluateToolGateAsync } from "@cxp-js/gate";

const stores = createRedisStores({ url: "redis://localhost:6379/0" });

const server = createUnifiedGatewayServer({
  upstreamUrl: "http://127.0.0.1:3000",
  defaultScope,
  mode: "enforce",
  nonceStore: stores.nonceStore,
  velocityTracker: stores.velocityTracker,
});

const decision = await evaluateToolGateAsync({
  call,
  view,
  contract,
  snapshot,
  config,
  evaluationTime,
  store: stores.toolGateStore,
});
```

Or pass `nonceStore` / `velocityTracker` to `createGateProxyServer`,
`createStdioMcpGateProxy`, or `evaluateGateAsync`, and `toolGateStore` to
`evaluateToolGateAsync`.

The PostgreSQL backend creates its `cxp_nonces` and `cxp_velocity_events` tables
and indexes on connect by default, along with the gate-00 `cxp_tg_windows`,
`cxp_tg_reservations`, `cxp_tg_reservation_limits`, and `cxp_tg_proofs` tables
(disable with `initSchema: false`; scope with `schema: "my_schema"`).

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/gate`, `@cxp-js/verify`
- [`CHANGELOG.md`](https://github.com/cxp-oss/cxp/blob/main/CHANGELOG.md) · Latest: 0.5.0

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

## License

MIT
