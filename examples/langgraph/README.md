# LangGraph / LangChain tool enforcement with `@cxp-js/adapters/langgraph`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — wraps a StructuredTool-like object and runs a
  drop-in graph tool node with mixed allowed/denied calls.
- **Adapter:** `@cxp-js/adapters/langgraph` (`wrapLangGraphTool`,
  `wrapLangGraphTools`, `createLangGraphToolNode`) plus
  `@cxp-js/adapters/handoff` for sub-agent delegation.
- **Integration tests:** `packages/adapters/test/adapters.test.ts` and
  `packages/python/tests/test_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/invoke` endpoint.
- **Security test:** `security/attack.ts` — blocks amount/env/tool escalation,
  rapid-fire spend loops, sub-agent scope widening, and tampered receipts.

## Run

```sh
node examples/langgraph/main.ts
node examples/langgraph/security/attack.ts
python examples/langgraph/main.py
```

## Python

```python
from cxp_gate.adapters.langgraph import (
    create_langgraph_tool_node,
    wrap_langgraph_tool,
)

gate = CxpLocalGate(scope=scope)
refund_tool = wrap_langgraph_tool(refund_fn, gate=gate, tool_name="issue_refund")
node = create_langgraph_tool_node({"issue_refund": refund_fn}, gate)
```

## Deploy

```sh
cd examples/langgraph/deploy
CXP_DOMAIN=langgraph.example.com docker compose up --build -d
```

POST `{"tool":"issue_refund","args":{"order_id":"ord_1","amount_usd":40,"env":"staging"}}`
to `https://langgraph.example.com/invoke`.
