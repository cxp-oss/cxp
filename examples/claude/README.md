# Claude tool-use enforcement with `@cxp-js/adapters/claude`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — scripted Anthropic Messages tool loop where
  an escalated refund is denied before the handler runs and an in-cap refund
  succeeds.
- **Adapter:** `@cxp-js/adapters/claude` (`createClaudeToolLoop` /
  `protectClaudeToolLoop`), duck-typed against any client exposing
  `messages.create(request)`.
- **Integration tests:** `packages/adapters/test/adapters.test.ts` and
  `packages/python/tests/test_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy calling
  the Anthropic Messages API via native `fetch` with `ANTHROPIC_API_KEY`.
- **Security test:** `security/attack.ts` — blocks amount/env/tool escalation,
  rapid-fire spend loops, and verifies/rejects receipts.

## Run

```sh
node examples/claude/main.ts
node examples/claude/security/attack.ts
```

## Use with your Anthropic client

```ts
import Anthropic from "@anthropic-ai/sdk"; // your existing SDK
import { createClaudeToolLoop } from "@cxp-js/adapters/claude";

const result = await createClaudeToolLoop({
  client: new Anthropic(),
  model: "claude-sonnet-4-5",
  prompt: "Refund order ord_123 for $120",
  tools: [
    {
      name: "issue_refund",
      description: "Issue a refund",
      input_schema: { type: "object" },
      execute: async (input) => refundService.issue(input),
    },
  ],
  agentPrivateKey,
  delegationChain,
  directory,
  gatePrivateKey,
  mode: "enforce",
});
console.log(result.decisions); // one signed receipt per tool_use
```

The adapter imports no SDK. On DENY the tool handler is never invoked; Claude
receives a `tool_result` with `is_error: true` containing the signed denial
receipt. In `audit` mode the handler runs and the decision is `AUDIT_ONLY`.

## Deploy

```sh
cd examples/claude/deploy
ANTHROPIC_API_KEY=sk-ant-... CXP_DOMAIN=claude.example.com docker compose up --build -d
```

POST `{"prompt":"Refund order ord_1 for $40"}` to `https://claude.example.com/invoke`.
