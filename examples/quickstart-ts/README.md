# TypeScript quickstart — one-call MCP guard

Install `@cxp-js/adapters` and wrap an MCP tool registry in one call:

```ts
import { protectMcpServer } from "@cxp-js/adapters";

const server = await protectMcpServer(
  { refund: ({ amount_usd }) => ({ refunded: amount_usd }) },
  { store: "memory", pqMode: "compliance", budgetUsd: 50,
    tools: { refund: { maxAmountUsd: 50 } } }
);

const result = await server.callTool("refund", { amount_usd: 5000, env: "default" });
console.log(result.decision, result.reason, result.receipt_sha256);
// DENY amount_cap_exceeded <sha256> — the refund handler never ran
```

The `store` is fail-closed: only the literal `"memory"` selects in-process
stores. Point it at `redis://…` or `postgresql://…` for shared replay and
velocity state; an unreachable store throws at startup.

Run the local repository example from the repository root with Node 22:

```sh
node examples/quickstart-ts/main.ts
```

For a stock stdio MCP server without code changes, wrap the command with the
client sidecar:

```sh
npx @cxp-js/cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

See also [`examples/quickstart-py`](../quickstart-py) for the Python equivalent.
