# cxp-py

Python implementation of the [CXP (Cryptographic eXecution Profile)](https://cxp.dev) gate: signed single-use mandates, strictly monotonic delegation, spend and velocity limits, circuit breakers, and tamper-evident execution receipts for AI-agent tool calls.

```bash
pip install cxp-py
```

## Protect a tool in 30 seconds

Wrap one line around the tool your agent already calls, and every call outside
the signed scope is refused before the handler runs:

```python
from cxp_gate import evaluate_tool_gate, InMemoryToolGateStore

decision = evaluate_tool_gate(call=..., view=..., contract=..., snapshot=...,
                              config=..., store=InMemoryToolGateStore())
decision["decision"]  # "allow" | "deny", with a tamper-evident receipt
```

Or protect an MCP handler in place:

```python
from cxp_gate import protect_mcp_tool_handler
# wrap your existing setRequestHandler(CallToolRequestSchema, ...) callback
```

There is no service to stand up and no database to provision. The full copy-paste
quickstart — Node and Python — is at <https://cxp.dev/docs>.

The import package is `cxp_gate`:

```python
from cxp_gate import (
    create_execution_mandate,
    create_delegation_grant,
    evaluate_gate,
    evaluate_tool_gate,
    evaluate_tool_gate_async,
    InMemoryToolGateStore,
    verify_execution_receipt,
)
```

`evaluate_tool_gate` implements the gate-00 tool-call decision envelope with
strict JSON parsing, deterministic canonical digests, 11 ordered checks,
reservation/commit/release velocity accounting, single-use proof marks, and
tamper-evident receipts. Pass a custom store with `check_and_reserve`,
`release_reservation`, `commit_reservation`, and `mark_proof` to back it with
distributed state; `evaluate_tool_gate_async` accepts awaitable store methods.
`InMemoryToolGateStore` is the default.

The same integration surfaces ship in this distribution: adapter bootstrap and denial helpers (`create_adapter_gate`, `build_signed_mcp_tool_call`, `build_mcp_tool_call_payload`, `extract_mcp_mandate`, `strip_mcp_mandate`, `is_denied`, `CxpAdapterDeniedError`), MCP middleware and server protection (`create_mcp_gate_middleware`, `protect_mcp_tool_handler`, `protect_mcp_server`), a Claude Messages tool loop and MCP bridge (`create_claude_tool_loop`, `protect_claude_tool_loop`, `create_claude_mcp_bridge`), LangGraph tools (`wrap_langgraph_tool`, `wrap_langgraph_tools`, `create_langgraph_tool_node`, `CxpLocalGate`), sub-agent handoff attenuation and verification (`attenuate_sub_agent_handoff`, `verify_sub_agent_handoff`), a FastMCP client wrapper (`CxpFastMcpClient`), and a transparent MCP `stdio` proxy (`cxp-gate-py --mode audit`).

`cxp-py` also carries full parity with the `@cxp-js/*` packages in one distribution:

- **Merkle ledger** — RFC 6962/9162 SHA-256 trees, inclusion and consistency proofs, hybrid Signed Tree Heads, witness quorum, and split-view detection (`build_merkle_tree`, `generate_inclusion_proof`, `verify_inclusion_proof`, `generate_consistency_proof`, `verify_consistency_proof`, `sign_tree_head`, `verify_tree_head`, `verify_sth_with_witnesses`, `detect_sth_split_view`).
- **Verification SDK** — CXP-001 principal discovery, SSRF guards, key epochs, and offline verification of receipts, ledger entries, and webhooks (`fetch_discovery_document`, `validate_discovery_document`, `verify_execution_receipt_with_discovery`, `verify_ledger_with_discovery`, `verify_webhook_with_discovery`).
- **Distributed stores** — Redis RESP and PostgreSQL wire-protocol nonce, velocity, and tool-gate reservation stores with no extra runtime dependency (`create_redis_stores`, `create_postgres_stores`).
- **Co-signing and CLI** — `cosign_execution_mandate`, plus the standalone offline verifier `cxp-verify` (`receipt`, `ledger`, `webhook`), also reachable as `python -m cxp_gate receipt|ledger|webhook`.

Full documentation, the wire specification (CXP-001), and the TypeScript counterparts are at <https://cxp.dev/docs/python>.

Runtime dependency: `cryptography` (for `ECDSA-P256` / `Ed25519` / ML-DSA primitives). Everything else is Python standard library. CXP is vendor-neutral and model-provider-neutral.

## Development / running tests

`crypto.py` requires ML-DSA, which is only available in `cryptography >= 43`. If the interpreter already has an older build (for example, an OS-packaged version), the suite skips with an explicit message instead of failing at import time. Install the declared dependency in a virtual environment to run the tests:

```bash
python3 -m venv .venv
.venv/bin/pip install 'cryptography>=51.0.1'
.venv/bin/python -m unittest discover -s tests -v
```

## Links

- Source repository: <https://github.com/cxp-oss/cxp>
- PyPI package: <https://pypi.org/project/cxp-py/>
- TypeScript packages: [`@cxp-js/*` on npm](https://www.npmjs.com/package/@cxp-js/gate)
