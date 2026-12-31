# HTTP transport-gate proxy with `@cxp-js/adapters/proxy` and `cxp_gate`

Deliverables in this directory:

- **Minimal examples:** `main.ts` and `main.py` — detached-mandate allow on a
  raw JSON route, with replay rejected by the single-use nonce store.
- **Adapters:** TypeScript `@cxp-js/adapters/proxy` (`createCxpProxyServer`,
  `createCxpFetchAgent`, `resolveDetachedMandate`, `buildProxyToolPolicies`) and
  Python `cxp_gate` (`create_cxp_proxy_server`, `create_cxp_fetch_agent`,
  `resolve_detached_mandate`, `wrap_proxy_fetch`, `build_proxy_tool_policies`).
- **Integration tests:** `packages/adapters/test/proxy.test.ts` and
  `packages/python/tests/test_proxy_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  an enforced reverse proxy with inline detached mandates.
- **Security tests:** `security/attack.ts` and `security/attack.py` — block
  missing/tampered mandates, predicate violations, mandate replay, and
  cumulative spend loops.

## Run

```sh
node examples/proxy/main.ts
node examples/proxy/security/attack.ts
python examples/proxy/main.py
python examples/proxy/security/attack.py
```

## Gate any HTTP API

The root cause of proxy/WAF header bloat is stuffing signatures into headers.
CXP compact headers carry only the digest; the mandate JSON travels detached and
is resolved by `X-CXP-Mandate-SHA256`:

```ts
import { createCxpProxyServer } from "@cxp-js/adapters/proxy";

const proxy = createCxpProxyServer({
  upstreamUrl: "https://api.example.com",
  routes: [
    {
      path: "/v1/refund",
      kind: "raw-json",
      tool: "refund",
      mandateLocation: "inline-meta",
      contract: {
        tool: "refund",
        monetary: { path: "amount_usd", scale: 1 },
        predicates: [{ path: "amount_usd", op: "lte", value: 100 }],
      },
    },
  ],
  resolveMandate: async (sha256) => mandateRegistry.get(sha256),
  agentPrivateKey,
  delegationChain,
  directory,
  gatePrivateKey,
  mode: "enforce",
});
```

Routes support `mcp`, `openapi`, `raw-json`, and `passthrough` kinds. Denied
requests return `403` with `X-CXP-Reason` and a signed receipt digest; replay
returns `mandate_replay_detected`.

```python
from cxp_gate import create_cxp_proxy_server

proxy = create_cxp_proxy_server({
    "upstreamUrl": "https://api.example.com",
    "routes": [{
        "path": "/v1/refund",
        "kind": "raw-json",
        "tool": "refund",
        "mandateLocation": "inline-meta",
        "contract": {
            "tool": "refund",
            "monetary": {"path": "amount_usd", "scale": 1},
            "predicates": [{"path": "amount_usd", "op": "lte", "value": 100}],
        },
    }],
    "resolveMandate": lambda sha256: mandate_registry.get(sha256),
    **gate_options,
})
```

For outbound calls, `createCxpFetchAgent(gate, { routes })` (TypeScript) and
`create_cxp_fetch_agent(gate, {"routes": routes})` or
`wrap_proxy_fetch(fetch_fn, options, routes=routes)` (Python) gate every call
before it leaves the process and raise `CxpAdapterDeniedError` before an
out-of-scope request is sent. Create the gate with
`buildProxyToolPolicies(routes)` / `build_proxy_tool_policies(routes)`.

## Deploy

```sh
cd examples/proxy/deploy
CXP_UPSTREAM_URL=http://upstream:9000 CXP_DOMAIN=proxy.example.com docker compose up --build -d
```

POST `{"amount_usd":40,"env":"staging","_meta":{"cxp_mandate":{...}}}` to
`https://proxy.example.com/v1/refund`. The proxy verifies and strips the
mandate before forwarding the body upstream.
