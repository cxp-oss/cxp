# Vercel AI SDK tool enforcement with `@cxp-js/adapters/vercel-ai`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — wraps individual Vercel AI SDK tools and a
  whole tool set via `cxpTools`, with allowed and denied calls plus a verified
  signed receipt.
- **Adapter:** `@cxp-js/adapters/vercel-ai` (`wrapVercelAITool`,
  `wrapVercelAITools`, `cxpTools`), duck-typed against `tool()` objects exposing
  `execute(input, options)`.
- **Integration tests:** `packages/adapters/test/vercel-ai.test.ts`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/invoke` endpoint.
- **Security test:** `security/attack.ts` — blocks amount/env/tool escalation,
  rapid-fire spend loops, and tampered receipts.

## Run

```sh
node examples/vercel-ai/main.ts
node examples/vercel-ai/security/attack.ts
```

## Wrap your AI SDK tools

A whole tool set shares one gate so spend/velocity windows and the 5-second
kill switch span all tools:

```ts
import { cxpTools } from "@cxp-js/adapters/vercel-ai";

const tools = cxpTools({ issue_refund: refundTool, lookup_order }, gateOptions);
// Denied `execute(input, options)` throws CxpAdapterDeniedError before the handler runs.
```

Tools without an `execute` function have no server-side execution to gate and
are returned unchanged. On DENY the handler is never called and the thrown
`CxpAdapterDeniedError` carries a signed receipt verifiable offline with
`verifyExecutionReceipt` from `@cxp-js/gate`.

## Deploy

```sh
cd examples/vercel-ai/deploy
CXP_DOMAIN=vercel-ai.example.com docker compose up --build -d
```

POST `{"tool":"issue_refund","args":{"order_id":"ord_1","amount_usd":40,"env":"staging"}}`
to `https://vercel-ai.example.com/invoke`.
