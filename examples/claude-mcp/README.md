# Claude + MCP enforcement with `@cxp-js/adapters`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — Claude Messages tool loop discovers MCP tools
  through `createClaudeMcpBridge`, and every `tools/call` carries a signed CXP
  mandate verified by `createMcpGateMiddleware`.
- **Adapter:** `@cxp-js/adapters/mcp` (`createClaudeMcpBridge`, `createMcpGateMiddleware`)
  plus `@cxp-js/adapters/claude` (`createClaudeToolLoop`).
- **Integration tests:** `packages/adapters/test/adapters.test.ts` and
  `packages/python/tests/test_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy that
  serves Claude `/invoke` over an in-process CXP-protected MCP server.
- **Security test:** `security/attack.ts` — blocks amount/env/tool escalation,
  rapid-fire spend loops, mandate replay, and tampered receipts.

## Run

```sh
node examples/claude-mcp/main.ts
node examples/claude-mcp/security/attack.ts
```

## Use the bridge

```ts
import { createClaudeMcpBridge, createClaudeToolLoop } from "@cxp-js/adapters";

const bridge = createClaudeMcpBridge({
  client: { request: (msg) => myMcpTransport.send(msg) }, // your MCP client transport
  agentPrivateKey,
  delegationChain,
  directory,
  gatePrivateKey,
  defaultScope: scope,
});

const tools = await bridge.claudeTools(); // tools/list + signed tools/call executor
const result = await createClaudeToolLoop({ client, model, prompt, tools, ...gateOptions });
```

Every outgoing MCP `tools/call` includes a signed mandate at
`params._meta.cxp_mandate`; the server-side `createMcpGateMiddleware` verifies
it, strips it before dispatch, rejects replays, and returns a signed denial
receipt on `is_error: true` tool results.

## Deploy

```sh
cd examples/claude-mcp/deploy
ANTHROPIC_API_KEY=sk-ant-... CXP_DOMAIN=claude-mcp.example.com docker compose up --build -d
```

POST `{"prompt":"Refund order ord_1 for $40"}` to
`https://claude-mcp.example.com/invoke`.
