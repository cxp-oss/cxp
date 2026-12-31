# Python quickstart — one-call MCP guard

Install `cxp-py` and protect a tool registry in one call:

```python
from cxp_gate import protect_mcp_server, verify_execution_receipt

server = protect_mcp_server(
    {"refund": lambda args: {"refunded": args["amount_usd"]}},
    store="memory",
    pq_mode="compliance",
    budget_usd=50,
    tools={"refund": {"maxAmountUsd": 50}},
)

result = server.call_tool("refund", {"amount_usd": 5000, "env": "default"})
print(result["decision"], result["reason"], result["receipt_sha256"])
# DENY amount_cap_exceeded <sha256> — the refund handler never ran
assert verify_execution_receipt(result["receipt"], server.gate_public_key)["valid"]
```

The `store` is fail-closed: only the literal `"memory"` selects in-process
stores. Point it at `redis://…` or `postgresql://…` for shared replay and
velocity state; an unreachable store raises `GuardConfigurationError` at startup.

Run the local repository example from the repository root:

```sh
python examples/quickstart-py/main.py
```

For a stock stdio MCP server without code changes, wrap the command with the
client sidecar:

```sh
python -m cxp_gate.cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

The `python -m cxp_gate wrap ...` spelling is equivalent.

## CrewAI hooks

`protect_crewai_agent`, `before_tool_call`, `after_tool_call`, and `bind` are
re-exported from the top-level `cxp_gate` package. Denied tool calls return
`False` (fail-closed) before the tool body runs, and `after_tool_call` batches
the signed receipt for Merkle export. Use the `bind` context manager (or
`with server.bind():`) so the active gate is always reset, even on error:

```python
from cxp_gate import bind, export_merkle_batch

with bind(server) as guard:  # equivalent to: with server.bind():
    ...  # CrewAI before/after hooks are bound to this gate

batch = export_merkle_batch(ledger_id="my-crew")  # signed Merkle tree head
```

For enterprise sub-agent handoffs, narrow the scope without dropping to raw
signer calls:

```python
handoff = server.attenuate("child-agent", {**scope, "allowed_tools": ["read_doc"]})
child = server.child_gate({**scope, "allowed_tools": ["read_doc"]})
```

See also [`examples/quickstart-ts`](../quickstart-ts) for the TypeScript equivalent.
