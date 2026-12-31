# PostgreSQL / SQL execution-sink enforcement with `@cxp-js/adapters/postgres`

Five deliverables in this directory:

- **Minimal example:** `main.ts` / `main.py` — wraps a `query(sql, params)`
  function, gates a `SELECT`, and denies an out-of-mode `INSERT`.
- **Adapter:** `@cxp-js/adapters/postgres` (`wrapPostgresQuery`,
  `wrapPostgresClient`, `buildPostgresToolPolicy`, `buildPostgresPayload`,
  `evaluatePostgresQuery`) and `cxp_gate.adapters.postgres`
  (`wrap_postgres_query`, `wrap_postgres_client`,
  `build_postgres_tool_policy`, `build_postgres_payload`,
  `evaluate_postgres_query`), duck-typed against any `pg`-like client or bare
  query function — no driver import is required.
- **Integration tests:** `packages/adapters/test/postgres.test.ts` and
  `packages/python/tests/test_postgres_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/postgres/query` endpoint.
- **Security test:** `security/attack.ts` / `security/attack.py` — blocks
  destructive DDL, stacked-statement smuggling, and detached-mandate replay.

## Run

```sh
node examples/postgres/main.ts
node examples/postgres/security/attack.ts
python examples/postgres/main.py
python examples/postgres/security/attack.py
```

## Wrap SQL traffic

CXP maps a SQL call to deterministic scope primitives:

- `allowed_tools` → tool gate (`postgres.query` by default)
- `allowed_envs` → environment gate (`default`, `prod`, …)
- `allowSql` → normalized SQL verb mode (`read`, `write`, or `ddl`)
- optional `maxRows` → truncates result rows after a permitted query

```ts
import { wrapPostgresQuery } from "@cxp-js/adapters/postgres";

const query = wrapPostgresQuery(client.query.bind(client), {
  ...gateOptions,
  allowSql: "read",
});
// Denied statements throw CxpAdapterDeniedError before reaching the driver.
```

`wrapPostgresClient` proxies a `pg`-like client and guards statements executed
inside a `transaction(fn)` callback as well. Detached mandates resolved through
`resolveMandate` are single-use; replay returns `mandate_replay_detected`.

## Deploy

```sh
cd examples/postgres/deploy
CXP_DOMAIN=postgres.example.com docker compose up --build -d
```

POST `{"sql":"SELECT 1","params":[]}` to
`https://postgres.example.com/postgres/query`.
