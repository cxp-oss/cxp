# CrewAI tool-hook enforcement with `cxp_gate.adapters`

Five deliverables in this directory:

- **Minimal example:** `main.py` — binds a CXP gate with `bind()`, runs the
  CrewAI `before_tool_call` / `after_tool_call` hooks, verifies the receipt, and
  exports a signed Merkle batch.
- **Adapter:** `cxp_gate.adapters` (CrewAI hooks re-exported from top-level
  `cxp_gate` as `protect_crewai_agent`, `bind`, `before_tool_call`,
  `after_tool_call`, `get_active_gate`, `get_receipt_batch`,
  `export_merkle_batch`).
- **Integration tests:** `packages/python/tests/test_guard.py`.
- **Security test:** `security/attack.py` — blocks unbound-gate calls, amount
  and tool escalation, and cumulative spend loops before the tool body runs.
- **Merklized receipts:** every allowed call batches a signed receipt you can
  export and verify offline.

## Run

```sh
python examples/crewai/main.py
python examples/crewai/security/attack.py
```

## Wire it into your crew

CrewAI registers tool hooks globally. The active gate lives in a `ContextVar`,
so concurrent crews binding different gates remain isolated. A denied call
returns `False` (fail-closed) and the tool body never executes.

```python
from cxp_gate import bind, export_merkle_batch, protect_mcp_server

server = protect_mcp_server(
    {"issue_refund": refund_handler},
    store="memory",
    pq_mode="compliance",
    budget_usd=50,
    tools={"issue_refund": {"maxAmountUsd": 50}},
)

with bind(server):  # resets the active gate even on error
    crew.kickoff()  # CrewAI's before/after tool hooks are now enforced

batch = export_merkle_batch(ledger_id="my-crew")  # signed Merkle tree head
```

`protect_crewai_agent(gate)` binds a gate manually and registers the hooks; use
`bind(gate)` whenever possible so the context is always reset.

See also [`examples/quickstart-py`](../quickstart-py) for the one-call Python
quickstart and [`examples/openai-agents`](../openai-agents) for the Python
OpenAI Agents adapter.
