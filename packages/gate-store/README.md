# `@cxp-js/gate-store`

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

## License

MIT
