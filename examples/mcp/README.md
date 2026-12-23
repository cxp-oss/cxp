# MCP server protection with `@cxp-js/adapters/mcp`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — runnable JSON-RPC MCP enforcement with a
  signed receipt for ALLOW and DENY.
- **Adapter:** `@cxp-js/adapters/mcp` (`createMcpGateMiddleware`,
  `protectMcpToolHandler`, `protectMcpServer`).
- **Integration tests:** `packages/adapters/test/adapters.test.ts` and
  `packages/python/tests/test_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy with a
  `/healthz` probe and `/mcp` JSON-RPC endpoint.
- **Security test:** `security/attack.ts` — blocks amount/env/tool escalation,
  mandate replay, rapid-fire spend loops, and tampered receipts.

## Run

```sh
node examples/mcp/main.ts
node examples/mcp/security/attack.ts
```

## Wire it into your server

Either wrap the raw JSON-RPC transport:

```ts
import { createMcpGateMiddleware } from "@cxp-js/adapters/mcp";

const gate = createMcpGateMiddleware({ agentPrivateKey, delegationChain, directory, gatePrivateKey });
const handleRpc = gate.wrap(rpcHandler); // JSON-RPC `tools/call` enforced before rpcHandler
```

Or wrap the MCP SDK handler / registry:

```ts
import { protectMcpToolHandler } from "@cxp-js/adapters/mcp";
server.setRequestHandler(CallToolRequestSchema, protectMcpToolHandler(handler, options));
```

Server-side middleware and handlers require a signed mandate at
`params._meta.cxp_mandate` and fail closed with a signed DENY receipt when it is
missing or invalid. Mint client calls with `buildSignedMcpToolCall`; the adapter
verifies the mandate, strips it before forwarding, and rejects replays, batches,
and non-object JSON-RPC frames.

## Deploy

```sh
cd examples/mcp/deploy
CXP_DOMAIN=mcp.example.com docker compose up --build -d
```

The container runs `server.ts` on port 8787; Caddy terminates TLS and proxies
`/mcp` and `/healthz`. For multi-replica production, back the gate with
`@cxp-js/gate-store` (Redis or PostgreSQL) via `nonceStore` / `velocityTracker`.
