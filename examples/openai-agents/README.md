# OpenAI Agents SDK enforcement (`@cxp-js/adapters/openai-agents` + `cxp-py`)

Five deliverables in this directory (both TypeScript and Python):

- **Minimal examples:** `main.ts` and `main.py` — wrap a FunctionTool-like
  object, run an allowed and denied refund with a verified signed receipt, and
  protect a handoff with strictly monotonic delegation attenuation.
- **Adapters:** `@cxp-js/adapters/openai-agents`
  (`wrapOpenAIAgentsTool`, `wrapOpenAIAgentsTools`,
  `protectOpenAIAgentsHandoff`) and `cxp_gate.adapters.openai_agents`
  (`wrap_openai_agents_tool`, `protect_function_tool`,
  `protect_openai_agents_handoff`).
- **Integration tests:** `packages/adapters/test/openai-agents.test.ts` and
  `packages/python/tests/test_openai_agents_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/invoke` endpoint for the TypeScript adapter.
- **Security tests:** `security/attack.ts` and `security/attack.py` — block
  amount/env/tool escalation, rapid-fire spend loops, handoff widening,
  attenuated child cap escalation, and tampered receipts.

## Run

```sh
node examples/openai-agents/main.ts
node examples/openai-agents/security/attack.ts
python examples/openai-agents/main.py
python examples/openai-agents/security/attack.py
```

## TypeScript

```ts
import { wrapOpenAIAgentsTool } from "@cxp-js/adapters/openai-agents";

const refundTool = wrapOpenAIAgentsTool(myRefundTool, gateOptions);
// Denied `invoke(ctx, input)` throws CxpAdapterDeniedError before the handler runs.
```

`wrapOpenAIAgentsTools` wraps an array or record with one shared gate so spend
and velocity windows span the whole tool set. `protectOpenAIAgentsHandoff`
verifies monotonic attenuation up front and throws on any widening before a
grant is signed.

## Python

```python
from cxp_gate import wrap_openai_agents_tool, protect_openai_agents_handoff

refund_tool = wrap_openai_agents_tool(my_refund_tool, gate_options)
# Denied `on_invoke_tool(ctx, args)` raises CxpAdapterDeniedError.

protected = protect_openai_agents_handoff(
    handoff, gate_options, child_scope=narrowed_scope,
)
```

`protect_function_tool(gate_options, name=...)` decorates an
`on_invoke_tool(ctx, args)` function directly. No OpenAI package is imported;
the adapters duck-type the shapes the SDK already uses.

## Deploy

```sh
cd examples/openai-agents/deploy
CXP_DOMAIN=openai-agents.example.com docker compose up --build -d
```

POST `{"tool":"issue_refund","args":{"order_id":"ord_1","amount_usd":40,"env":"staging"}}`
to `https://openai-agents.example.com/invoke`.
