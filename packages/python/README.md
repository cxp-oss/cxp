# cxp-py

Python implementation of the [CXP (Cryptographic eXecution Profile)](https://cxp.dev) gate: signed single-use mandates, strictly monotonic delegation, spend and velocity limits, circuit breakers, and tamper-evident execution receipts for AI-agent tool calls.

```bash
pip install cxp-py
```

The import package is `cxp_gate`:

```python
from cxp_gate import (
    create_execution_mandate,
    create_delegation_grant,
    evaluate_gate,
    verify_execution_receipt,
)
```

Wrappers for LangGraph and FastMCP (`wrap_langgraph_tool`, `CxpFastMcpClient`) and a transparent MCP `stdio` proxy (`cxp-gate-py --mode audit`) ship in the same distribution.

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
