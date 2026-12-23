# `@cxp-js/adapters`

First-class, zero-dependency CXP enforcement adapters for MCP servers, Claude
(Anthropic Messages API) tool loops, LangGraph/LangChain tools, and sub-agent
handoffs.

Every adapter evaluates each tool invocation through `@cxp-js/gate` **before**
the underlying handler can run, fails closed in `enforce` mode, and returns or
throws a signed CXP Execution Receipt (`ALLOW`, `DENY`, or `AUDIT_ONLY`).
No SDK is imported; adapters duck-type the shapes each framework already uses.

## Protect a tool in one line

```ts
import { createMcpGateMiddleware } from "@cxp-js/adapters/mcp";
const handler = createMcpGateMiddleware(gateOptions).wrap(myJsonRpcHandler);
```

```ts
import { createClaudeToolLoop } from "@cxp-js/adapters/claude";
await createClaudeToolLoop({ client, model, prompt, tools, ...gateOptions });
```

```ts
import { wrapLangGraphTool } from "@cxp-js/adapters/langgraph";
const refund = wrapLangGraphTool(dbTool, gateOptions);
```

A call without a matching signed permission is refused before your handler runs,
and the refusal itself is a signed receipt you can verify offline.

## Install

```sh
npm install @cxp-js/adapters
```

Subpath exports:

| Import | Surface |
| --- | --- |
| `@cxp-js/adapters` | All adapters and shared helpers |
| `@cxp-js/adapters/mcp` | `createMcpGateMiddleware`, `protectMcpToolHandler`, `protectMcpServer` |
| `@cxp-js/adapters/claude` | `createClaudeToolLoop`, `protectClaudeToolLoop` |
| `@cxp-js/adapters/langgraph` | `wrapLangGraphTool`, `wrapLangGraphTools`, `createLangGraphToolNode` |
| `@cxp-js/adapters/handoff` | `attenuateSubAgentHandoff`, `verifySubAgentHandoff` |

## Quick start

```ts
import { createMcpGateMiddleware } from "@cxp-js/adapters/mcp";

const gate = createMcpGateMiddleware({
  defaultScope: {
    allowed_tools: ["issue_refund"],
    allowed_envs: ["staging"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 5,
    window_seconds: 300,
    require_human_quorum: false,
  },
  mode: "enforce",
});

// Wrap your existing JSON-RPC handler. Denied calls never reach `next`.
const handleJsonRpc = gate.wrap(async (message) => {
  return await handleToolCall(message.params.name, message.params.arguments);
});
```

Server-side middleware rejects calls that lack a valid signed mandate at
`params._meta.cxp_mandate` by default. In production, pass an explicit
`agentPrivateKey`, human-rooted `delegationChain`, `directory` (or
`getDirectory` for live 5-second circuit breakers), and `gatePrivateKey` rather
than ephemeral defaults; local clients can mint signed calls with
`buildSignedMcpToolCall` from `@cxp-js/adapters`.

### MCP

- `createMcpGateMiddleware(options)` intercepts JSON-RPC `tools/call` messages,
  requires and verifies a signed `params._meta.cxp_mandate` (fail-closed),
  rejects JSON-RPC batches and non-object frames, strips the mandate before
  forwarding, and returns a JSON-RPC `-32003` error with a signed receipt on
  DENY.
- `protectMcpToolHandler(handler, options)` wraps an MCP SDK
  `setRequestHandler(CallToolRequestSchema, ...)` callback, requires a signed
  mandate by default, and returns an `isError: true` `tool_result` on DENY.
- `protectMcpServer(handlers, options)` guards an in-process tool registry; the
  underlying handler is never invoked when the gate denies.

### Claude

`createClaudeToolLoop({ client, model, tools, prompt, ...gateOptions })` runs the
Messages API tool loop. Pass any client exposing `messages.create(request)`. On
DENY the tool handler is not called; Claude receives a `tool_result` with
`is_error: true` containing the signed receipt.

### LangGraph

Wrap a function or a StructuredTool-like object (`invoke`/`call`):

```ts
import { wrapLangGraphTool } from "@cxp-js/adapters/langgraph";

const refundTool = wrapLangGraphTool(myRefundTool, gateOptions);
// Denied invocation throws CxpAdapterDeniedError before `myRefundTool` runs.
```

`createLangGraphToolNode(tools, options)` is a drop-in tool node that emits
tool messages (error status on DENY) for every call in the last assistant
message.

### Sub-agent handoffs

```ts
import { attenuateSubAgentHandoff, verifySubAgentHandoff } from "@cxp-js/adapters/handoff";

const handoff = attenuateSubAgentHandoff({
  parentPrivateKey: parent.privateKey,
  parentChain,
  childKid: child.publicKey.kid,
  childScope, // must be a strict subset of the parent scope
});
```

Widening tools, environments, spend/velocity caps, validity windows, or dropping
argument constraints throws before any grant is signed.
`verifySubAgentHandoff(parentChain, childChain, directory)` requires a principal
directory and verifies prefix linkage, delegation signatures, and monotonic
attenuation for an existing child chain.

## Security

- Fail-closed: in `enforce` and `lockdown` modes denied handlers never run.
- Replay: mandates are single-use nonces; reuse returns `mandate_replay_detected`.
- Velocity: cumulative spend and call caps are enforced against the root grant.
- Receipts: every decision is signed by the gate key and verifiable offline with
  `verifyExecutionReceipt` from `@cxp-js/gate`.

## License

MIT
