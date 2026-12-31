# `@cxp-js/adapters`

**One sentence:** drop fail-closed, signed-permission checks in front of any AI-agent tool or infrastructure call — in five lines of code.

First-class, zero-dependency CXP enforcement adapters for MCP servers, the
Claude ↔ MCP bridge, Claude (Anthropic Messages API) tool loops,
LangGraph/LangChain tools, OpenAI Agents SDK tools/handoffs, Vercel AI SDK
tools, HTTP transport proxies, AWS, Kubernetes, PostgreSQL, Stripe, Terraform,
and sub-agent handoffs. The CrewAI hook adapter is Python-only
(`cxp_gate.adapters.crewai`).

Every adapter evaluates each tool invocation through `@cxp-js/gate` **before**
the underlying handler can run, fails closed in `enforce` mode, and returns or
throws a signed CXP Execution Receipt (`ALLOW`, `DENY`, or `AUDIT_ONLY`).
No SDK is imported; adapters duck-type the shapes each framework already uses.

## Quickstart (30 seconds)

```sh
npm install @cxp-js/adapters
```

Wrap a tool in one line — a denied call never reaches your handler and returns
a signed receipt you can verify offline:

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

```ts
import { cxpTools } from "@cxp-js/adapters/vercel-ai";
const tools = cxpTools({ pay }, gateOptions);
```

A call without a matching signed permission is refused before your handler runs,
and the refusal itself is a signed receipt you can verify offline:

```ts cxp-snippet
import { protectMcpServer } from "@cxp-js/adapters";

const server = await protectMcpServer(
  { refund: ({ amount_usd }) => ({ refunded: amount_usd }) },
  {
    store: "memory",
    pqMode: "compliance",
    budgetUsd: 50,
    tools: { refund: { maxAmountUsd: 50 } },
  }
);
const result = await server.callTool("refund", { amount_usd: 5000, env: "default" });
if (result.decision !== "DENY" || result.reason !== "amount_cap_exceeded") {
  throw new Error("expected amount_cap_exceeded denial");
}
await server.close();
```

## Install

```sh
npm install @cxp-js/adapters
```

Subpath exports:

| Import | Surface |
| --- | --- |
| `@cxp-js/adapters` | All adapters and shared helpers |
| `@cxp-js/adapters/mcp` | `createMcpGateMiddleware`, `protectMcpToolHandler`, `createClaudeMcpBridge`, low-level `protectMcpServer(handlers, AdapterGateOptions)` |
| `@cxp-js/adapters/guard` | `protectMcpServer`, `resolveStores` (one-call guard facade; also exported from root `@cxp-js/adapters`) |
| `@cxp-js/adapters/claude` | `createClaudeToolLoop`, `protectClaudeToolLoop` |
| `@cxp-js/adapters/langgraph` | `wrapLangGraphTool`, `wrapLangGraphTools`, `createLangGraphToolNode` |
| `@cxp-js/adapters/openai-agents` | `wrapOpenAIAgentsTool`, `wrapOpenAIAgentsTools`, `protectOpenAIAgentsHandoff` |
| `@cxp-js/adapters/vercel-ai` | `wrapVercelAITool`, `wrapVercelAITools`, `cxpTools` |
| `@cxp-js/adapters/proxy` | `createCxpProxyServer`, `createCxpFetchAgent`, `resolveDetachedMandate`, `buildProxyToolPolicies` |
| `@cxp-js/adapters/k8s` | `wrapKubernetesRequest`, `wrapKubernetesFetch`, `wrapKubernetesApi`, `parseKubernetesRequest` |
| `@cxp-js/adapters/postgres` | `wrapPostgresQuery`, `wrapPostgresClient`, `buildPostgresToolPolicy`, `buildPostgresPayload` |
| `@cxp-js/adapters/stripe` | `wrapStripeFetch`, `wrapStripeSink`, `parseStripeRequest`, `parseStripeBody` |
| `@cxp-js/adapters/terraform` | `wrapTerraformCli`, `wrapTerraformSubprocess`, `parseTerraformCli`, `hashTerraformPlan` |
| `@cxp-js/adapters/aws` | `wrapAwsRequest`, `wrapAwsSink`, `parseAwsCall`, `hashAwsMutation` |
| `@cxp-js/adapters/handoff` | `attenuateSubAgentHandoff`, `verifySubAgentHandoff` |

**Cross-language coverage:** `mcp`, `claude`, `langgraph`, `openai-agents`,
`handoff`, `proxy`, `k8s`, `postgres`, `stripe`, `terraform`, and `aws` ship in
both TypeScript (`@cxp-js/adapters/*`) and Python (`cxp_gate.adapters` /
top-level `cxp_gate`). The Vercel AI SDK adapter
(`@cxp-js/adapters/vercel-ai`) is TypeScript-only; the CrewAI hooks adapter
(`cxp_gate.adapters.crewai`) is Python-only. The one-call guard facade
`@cxp-js/adapters/guard` (`protectMcpServer`, `resolveStores`) mirrors Python's
`cxp_gate.protect_mcp_server` (with `resolve_stores`); both accept
`requireNativePq` / `require_native_pq`, which fails closed unless a native
ML-DSA binding is available. The transparent `cxp stdio` MCP proxy is
Python-only.

## MCP quick start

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

Runnable examples: [`examples/mcp`](https://github.com/cxp-oss/cxp/tree/main/examples/mcp) and [`examples/claude-mcp`](https://github.com/cxp-oss/cxp/tree/main/examples/claude-mcp).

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

Runnable example: [`examples/claude`](https://github.com/cxp-oss/cxp/tree/main/examples/claude).

`createClaudeToolLoop({ client, model, tools, prompt, ...gateOptions })` runs the
Messages API tool loop. Pass any client exposing `messages.create(request)`. On
DENY the tool handler is not called; Claude receives a `tool_result` with
`is_error: true` containing the signed receipt.

### LangGraph

Runnable example: [`examples/langgraph`](https://github.com/cxp-oss/cxp/tree/main/examples/langgraph).

Wrap a function or a StructuredTool-like object (`invoke`/`call`):

```ts
import { wrapLangGraphTool } from "@cxp-js/adapters/langgraph";

const refundTool = wrapLangGraphTool(myRefundTool, gateOptions);
// Denied invocation throws CxpAdapterDeniedError before `myRefundTool` runs.
```

`createLangGraphToolNode(tools, options)` is a drop-in tool node that emits
tool messages (error status on DENY) for every call in the last assistant
message.

### OpenAI Agents

Runnable example: [`examples/openai-agents`](https://github.com/cxp-oss/cxp/tree/main/examples/openai-agents).

Wrap any FunctionTool-like object exposing `invoke(ctx, input)`; handoffs
enforce strictly monotonic delegation attenuation:

```ts
import {
  wrapOpenAIAgentsTool,
  wrapOpenAIAgentsTools,
  protectOpenAIAgentsHandoff,
} from "@cxp-js/adapters/openai-agents";

const refundTool = wrapOpenAIAgentsTool(myRefundTool, gateOptions);
const tools = wrapOpenAIAgentsTools({ issue_refund: myRefundTool, lookup_order }, gateOptions);
const handoff = protectOpenAIAgentsHandoff(myHandoff, {
  ...gateOptions,
  childKid: child.publicKey.kid,
  childScope, // must be a strict subset of the parent scope
});
// Denied `invoke` throws CxpAdapterDeniedError before the handler runs.
```

### Vercel AI SDK

Runnable example: [`examples/vercel-ai`](https://github.com/cxp-oss/cxp/tree/main/examples/vercel-ai).

Wrap any `tool()`-like object exposing `execute(input, options)`; a whole tool
set shares one gate so spend/velocity windows and kill switches span all tools:

```ts
import { cxpTools, wrapVercelAITool } from "@cxp-js/adapters/vercel-ai";

const tools = cxpTools({ issue_refund: refundTool, lookup_order }, gateOptions);
const single = wrapVercelAITool(refundTool, gateOptions);
// Denied `execute` throws CxpAdapterDeniedError before the handler runs.
```

Tools without an `execute` function have no server-side execution to gate and
are returned unchanged.

### Transport-gate proxy

Runnable example: [`examples/proxy`](https://github.com/cxp-oss/cxp/tree/main/examples/proxy).

`createCxpProxyServer(options)` is a fail-closed reverse proxy for `mcp`,
`openapi`, `raw-json`, and `passthrough` routes. Compact headers carry only the
mandate digest; the mandate JSON travels detached and is resolved by
`X-CXP-Mandate-SHA256` (or inline at `_meta.cxp_mandate` when a route sets
`mandateLocation: "inline-meta"`). Denied requests return `403` with
`X-CXP-Reason` and a signed receipt digest; replay returns
`mandate_replay_detected`.

```ts
import {
  createCxpProxyServer,
  createCxpFetchAgent,
  buildProxyToolPolicies,
} from "@cxp-js/adapters/proxy";

const routes = [
  {
    path: "/v1/refund",
    kind: "raw-json" as const,
    tool: "refund",
    policy: { maxAmountUsd: 100 },
  },
];

const proxy = createCxpProxyServer({
  upstreamUrl: "https://api.example.com",
  routes,
  resolveMandate: async (sha256) => mandateRegistry.get(sha256),
  ...gateOptions,
});

// Outbound: gate a WHATWG fetch or patch a target via install().
const gate = createAdapterGate({
  ...gateOptions,
  toolPolicies: buildProxyToolPolicies(routes),
});
const fetchAgent = createCxpFetchAgent(gate, { routes });
```

### Infrastructure, database, and payment sinks

Zero-dependency sink adapters gate provider mutations with the same scope,
argument-constraint, detached-mandate, and replay guarantees as the core
adapters:

| Subpath | Gates | Example |
| --- | --- | --- |
| `@cxp-js/adapters/k8s` | `k8s.<verb>` requests, fetches, and client APIs | [`examples/k8s`](https://github.com/cxp-oss/cxp/tree/main/examples/k8s) |
| `@cxp-js/adapters/postgres` | SQL statements and `transaction(fn)` callbacks | [`examples/postgres`](https://github.com/cxp-oss/cxp/tree/main/examples/postgres) |
| `@cxp-js/adapters/stripe` | Stripe REST writes with monetary contracts | [`examples/stripe`](https://github.com/cxp-oss/cxp/tree/main/examples/stripe) |
| `@cxp-js/adapters/terraform` | `terraform.plan/apply/destroy` with plan hashing | [`examples/terraform`](https://github.com/cxp-oss/cxp/tree/main/examples/terraform) |
| `@cxp-js/adapters/aws` | `aws.<service>.<operation>` control-plane calls | [`examples/aws`](https://github.com/cxp-oss/cxp/tree/main/examples/aws) |

**Kubernetes**

```ts
import { wrapKubernetesRequest } from "@cxp-js/adapters/k8s";
const k8s = wrapKubernetesRequest(myK8sRequest, gateOptions);
const res = await k8s({ method: "GET", path: "/api/v1/namespaces/prod/pods" });
// Out-of-scope verbs or namespaces throw CxpAdapterDeniedError with a signed receipt.
```

**PostgreSQL**

```ts
import { wrapPostgresQuery } from "@cxp-js/adapters/postgres";
const query = wrapPostgresQuery(myQuery, { ...gateOptions, allowSql: "read" });
const rows = await query("SELECT id FROM users WHERE id = $1", [1]);
// Writes beyond allowSql throw CxpAdapterDeniedError with a signed receipt.
```

**Stripe**

```ts
import { wrapStripeFetch } from "@cxp-js/adapters/stripe";
const stripeFetch = wrapStripeFetch(fetchImpl, gateOptions);
await stripeFetch("https://api.stripe.example.com/v1/charges", { method: "POST", body: { amount: 500, currency: "usd" } });
// Charges above max_amount_usd throw CxpAdapterDeniedError with a signed receipt.
```

**Terraform**

```ts
import { wrapTerraformCli } from "@cxp-js/adapters/terraform";
const terraform = wrapTerraformCli(runTerraform, gateOptions);
await terraform(["plan", "-out=tfplan"]);
await terraform({ args: ["apply", "tfplan"], planJson, workspace: "staging" });
// Drifted plans or out-of-scope workspaces throw CxpAdapterDeniedError.
```

**AWS**

```ts
import { wrapAwsRequest } from "@cxp-js/adapters/aws";
const aws = wrapAwsRequest(runAws, gateOptions);
const out = await aws({ service: "s3", operation: "GetObject", params: { Bucket: "b", Key: "k" } });
// Unlisted operations or mismatched resources throw CxpAdapterDeniedError.
```

See [`docs/sinks.md`](https://github.com/cxp-oss/cxp/blob/main/packages/adapters/docs/sinks.md)
for full scope mappings, argument constraints, and failure modes.

### Sub-agent handoffs

Runnable example: [`examples/handoff`](https://github.com/cxp-oss/cxp/tree/main/examples/handoff).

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

## Security

- Fail-closed: in `enforce` and `lockdown` modes denied handlers never run.
- Replay: mandates are single-use nonces; reuse returns `mandate_replay_detected`.
- Velocity: cumulative spend and call caps are enforced against the root grant.
- Receipts: every decision is signed by the gate key and verifiable offline with
  `verifyExecutionReceipt` from `@cxp-js/gate`.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/gate`, `@cxp-js/verify`, `@cxp-js/cli`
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

## License

MIT
