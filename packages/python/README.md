# cxp-py

**One sentence:** gate every Python AI-agent tool call with signed, single-use permissions and verifiable receipts — in about five lines of code.

Python implementation of the [CXP (Cryptographic eXecution Profile)](https://cxp.dev) gate: signed single-use mandates, strictly monotonic delegation, spend and velocity limits, circuit breakers, and tamper-evident execution receipts for AI-agent tool calls.

```bash
pip install cxp-py
```

## Quickstart (30 seconds)

Protect an in-process tool registry in one call and verify the denial receipt
offline:

```python cxp-snippet
from cxp_gate import protect_mcp_server, verify_execution_receipt

server = protect_mcp_server(
    {"refund": lambda args: {"refunded": args["amount_usd"]}},
    store="memory",
    pq_mode="compliance",
    budget_usd=50,
    tools={"refund": {"maxAmountUsd": 50}},
)
denied = server.call_tool("refund", {"amount_usd": 5000, "env": "default"})
assert denied["decision"] == "DENY"
assert denied["reason"] == "amount_cap_exceeded"
assert verify_execution_receipt(denied["receipt"], server.gate_public_key)["valid"]
server.close()
```

Every machine action carries a single-use mandate signed by the agent key and
capped by a human Delegation Grant. `CxpMandateSigner` attaches it to an
outbound MCP `tools/call` in one line (`ttl_seconds` defaults to 60):

```python cxp-snippet
from cxp_gate import CxpMandateSigner, create_delegation_grant, generate_key_pair

human = generate_key_pair(kid="human_root")  # ecdsa-p256 (human approver)
agent = generate_key_pair(kid="agent_bot", alg="hybrid-ecdsa-p256-mldsa65")
scope = {"allowed_tools": ["issue_refund"], "allowed_envs": ["staging"],
         "max_amount_usd": 500, "max_window_spend_usd": 1000,
         "max_calls_per_window": 5, "window_seconds": 300, "require_human_quorum": False}
grant = create_delegation_grant(human["privateKey"], subject_kid=agent["kid"], scope=scope)
signer = CxpMandateSigner(agent["privateKey"], [grant])  # 60s single-use mandate
call = signer.build_mcp_call("issue_refund", {"amount_usd": 120, "env": "staging"})
assert call["params"]["_meta"]["cxp_mandate"]["body"]["executor_kid"] == "agent_bot"
```

On the server side, protect an MCP handler in place so calls without a valid
signed mandate are refused before the tool runs:

```python cxp-snippet
from cxp_gate import (
    CxpMandateSigner,
    create_delegation_grant,
    generate_key_pair,
    protect_mcp_tool_handler,
    public_key_to_principal_entry,
)

human = generate_key_pair(kid="human_root")
agent = generate_key_pair(kid="agent_bot", alg="hybrid-ecdsa-p256-mldsa65")
gate_key = generate_key_pair(kid="gate_verifier", alg="hybrid-ecdsa-p384-mldsa87")
scope = {"allowed_tools": ["issue_refund"], "allowed_envs": ["staging"],
         "max_amount_usd": 500, "max_window_spend_usd": 1000,
         "max_calls_per_window": 5, "window_seconds": 300, "require_human_quorum": False}
grant = create_delegation_grant(human["privateKey"], subject_kid=agent["kid"], scope=scope)
directory = {
    "v": "1.0", "issuer": "https://example.test", "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(gate_key["publicKey"], "witness"),
    ],
    "circuit_breakers": [],
}
handler = protect_mcp_tool_handler(
    lambda request: {"content": [{"type": "text", "text": "refunded"}]},
    {
        "agentPrivateKey": agent["privateKey"],
        "delegationChain": [grant],
        "directory": directory,
        "gatePrivateKey": gate_key["privateKey"],
        "defaultScope": scope,
    },
)
call = CxpMandateSigner(agent["privateKey"], [grant]).build_mcp_call(
    "issue_refund", {"amount_usd": 120, "env": "staging"}, rpc_id="mcp_tool_call"
)
assert handler(call)["content"][0]["text"] == "refunded"
```

The lower-level `evaluate_tool_gate` decision envelope is available when you
need direct control over the call, view, contract, snapshot, config, and store:

```python
from cxp_gate import evaluate_tool_gate, InMemoryToolGateStore

decision = evaluate_tool_gate(call=..., view=..., contract=..., snapshot=...,
                              config=..., store=InMemoryToolGateStore())
decision["decision"]  # "allow" | "deny", with a tamper-evident receipt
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

The same integration surfaces ship in this distribution: adapter bootstrap and denial helpers (`create_adapter_gate`, `build_signed_mcp_tool_call`, `build_mcp_tool_call_payload`, `extract_mcp_mandate`, `strip_mcp_mandate`, `is_denied`, `CxpAdapterDeniedError`), MCP middleware and server protection (`create_mcp_gate_middleware`, `protect_mcp_tool_handler`, `protect_mcp_server`), a Claude Messages tool loop and MCP bridge (`create_claude_tool_loop`, `protect_claude_tool_loop`, `create_claude_mcp_bridge`), LangGraph tools (`wrap_langgraph_tool`, `wrap_langgraph_tools`, `create_langgraph_tool_node`, `CxpLocalGate`, also under `cxp_gate.adapters.langgraph`), sub-agent handoff attenuation and verification (`attenuate_sub_agent_handoff`, `verify_sub_agent_handoff`), a FastMCP client wrapper (`CxpFastMcpClient`), and and the Python-only transparent MCP `stdio` proxy (`cxp stdio --mode audit -- <mcp-server-cmd>`).

## Adapters

Framework adapters ship under `cxp_gate.adapters` and are re-exported from the top-level package. CrewAI (`cxp_gate.adapters.crewai`) is Python-only; the Vercel AI SDK adapter (`@cxp-js/adapters/vercel-ai`) is TypeScript-only. Every other adapter has a matching entrypoint in both ecosystems, including the HTTP transport-gate proxy.

The one-call guard facade is `protect_mcp_server` (with `resolve_stores`, also available from `cxp_gate.guard`), the Python counterpart of `@cxp-js/adapters/guard`'s `protectMcpServer`. It accepts `require_native_pq=True` to fail closed unless a native ML-DSA binding is available:

```python
from cxp_gate import protect_mcp_server

server = protect_mcp_server(
    {"refund": lambda args: {"refunded": args["amount_usd"]}},
    store="memory", pq_mode="compliance", budget_usd=50,
    tools={"refund": {"maxAmountUsd": 50}},
    require_native_pq=False,
)
res = server.call_tool("refund", {"amount_usd": 5000, "env": "default"})
```

- **MCP middleware** — `create_mcp_gate_middleware` and
  `protect_mcp_tool_handler` intercept JSON-RPC `tools/call` frames, require a
  signed `params._meta.cxp_mandate` by default, and fail closed with a signed
  receipt.

  ```python
  from cxp_gate import create_mcp_gate_middleware, create_adapter_gate

  gate = create_adapter_gate({"defaultScope": scope})
  middleware = create_mcp_gate_middleware(gate)
  response = middleware.handle(signed_tools_call, next_handler)
  ```

- **Claude tool loop** — `create_claude_tool_loop` (alias
  `protect_claude_tool_loop`) runs the Messages API tool loop and evaluates
  every `tool_use` block before the handler runs; denied calls return an
  `is_error` tool result with the signed receipt.

  ```python
  from cxp_gate import create_claude_tool_loop

  result = create_claude_tool_loop(
      client, model="claude-sonnet-4-5", prompt="Refund order ord_123 for $120",
      tools=[{"name": "issue_refund", "description": "Issue a refund",
              "input_schema": {"type": "object"}, "execute": refund}],
      gate=gate,
  )
  ```

- **Sub-agent handoffs** — `attenuate_sub_agent_handoff` narrows a parent chain
  for a child and raises on any widening; `verify_sub_agent_handoff` checks that
  the child chain cryptographically extends the parent chain.

  ```python
  from cxp_gate import attenuate_sub_agent_handoff, verify_sub_agent_handoff

  handoff = attenuate_sub_agent_handoff(
      parent_key, [root_grant], child_kid="child_01",
      child_scope={**scope, "allowed_tools": ["issue_refund"], "max_amount_usd": 100},
  )
  valid = verify_sub_agent_handoff([root_grant], handoff["chain"], directory)["valid"]
  ```

- **LangGraph / LangChain tools** — `wrap_langgraph_tool`, `wrap_langgraph_tools`,
  and `create_langgraph_tool_node` gate each invocation before the handler runs;
  denied calls raise `CxpAdapterDeniedError` with a signed receipt. Also
  importable from `cxp_gate.adapters.langgraph`.

  ```python
  from cxp_gate.adapters.langgraph import wrap_langgraph_tool, create_langgraph_tool_node

  refund = wrap_langgraph_tool(refund_fn, gate=gate, tool_name="issue_refund")
  node = create_langgraph_tool_node({"issue_refund": refund_fn}, gate)
  ```

- **CrewAI hooks** — `protect_crewai_agent`, `bind`, `before_tool_call`,
  `after_tool_call`, `get_active_gate`, `get_receipt_batch`, and
  `export_merkle_batch`. Hooks are registered globally and the active gate lives
  in a `ContextVar`, so concurrent crews stay isolated. A denied call returns
  `False` (fail-closed) before the tool body runs; `after_tool_call` batches
  signed receipts for Merkle export.

  ```python
  from cxp_gate import bind, protect_mcp_server

  server = protect_mcp_server({"issue_refund": refund}, store="memory", budget_usd=50)
  with bind(server):
      ...  # CrewAI before/after tool hooks enforce every call, fail-closed
  ```

- **OpenAI Agents SDK** — `wrap_openai_agents_tool` wraps a FunctionTool-like
  object exposing `on_invoke_tool(ctx, args)`; `protect_function_tool` is the
  decorator form; `protect_openai_agents_handoff` enforces strictly monotonic
  delegation attenuation and raises on any widening before a grant is signed.
  No OpenAI package import is required; denied calls raise
  `CxpAdapterDeniedError` with a signed receipt.

  ```python
  from cxp_gate import wrap_openai_agents_tool, protect_openai_agents_handoff

  refund_tool = wrap_openai_agents_tool(my_tool, gate_options)
  protected = protect_openai_agents_handoff(
      handoff, gate_options, child_scope=narrowed_scope, child_kid=child_kid
  )
  ```

- **Kubernetes execution sink** — `wrap_kubernetes_request`,
  `wrap_kubernetes_fetch`, and `wrap_kubernetes_api` gate Kubernetes API
  traffic before it leaves the process. Scope maps onto CXP primitives:
  `allowed_tools` gates the verb (`k8s.get`, `k8s.list`, `k8s.delete`, ...),
  `allowed_envs` gates the namespace (`prod`, `payments`, or `cluster`), and
  `arg_constraints` pins `resource`/`group`/`name`. `parse_kubernetes_request`
  and `build_kubernetes_payload` expose the canonical
  `verb/group/resource/namespace` operation; unknown operations fail closed
  and detached mandates return `mandate_replay_detected` on replay.

  ```python
  from cxp_gate import wrap_kubernetes_request

  k8s_request = wrap_kubernetes_request(request, gate_options)
  allowed = k8s_request({"method": "GET", "path": "/api/v1/namespaces/prod/pods"})
  # Out-of-scope verbs or namespaces raise CxpAdapterDeniedError with a signed receipt.
  ```

- **PostgreSQL / SQL execution sink** — `wrap_postgres_query` and
  `wrap_postgres_client` gate SQL statements before they reach a `pg`-like
  driver or bare `query(sql, params)` function. `allowed_tools` gates
  `postgres.query`, `allowed_envs` gates the environment, and `allowSql`
  (`read` | `write` | `ddl`) attaches normalized verb predicates; optional
  `maxRows` truncates rows. `wrap_postgres_client` also guards statements
  inside `transaction(fn)`. No driver package import is required.

  ```python
  from cxp_gate import wrap_postgres_query

  query = wrap_postgres_query(driver_query, {**gate_options, "allowSql": "read"})
  rows = query("SELECT id FROM users WHERE id = $1", [1])
  # Writes beyond allowSql raise CxpAdapterDeniedError with a signed receipt.
  ```

- **Stripe payments execution sink** — `wrap_stripe_fetch` (alias
  `wrap_stripe_sink`) gates Stripe REST traffic before it leaves the process.
  The adapter derives `stripe.<resource>.<action>` from path, method, and body,
  and attaches a monetary contract (`amount` -> `amount_cents`, `currency`,
  `allowedCurrencies` default `["USD"]`) to financial writes. Unknown paths
  fail closed with `unknown_stripe_operation`; detached mandate replay returns
  `mandate_replay_detected`.

  ```python
  from cxp_gate import wrap_stripe_fetch

  stripe_fetch = wrap_stripe_fetch(fetch_impl, gate_options)
  res = stripe_fetch("https://api.stripe.example.com/v1/charges", {"method": "POST", "body": "amount=500&currency=usd"})
  # Charges above max_amount_usd raise CxpAdapterDeniedError with a signed receipt.
  ```

- **Terraform control-plane execution sink** — `wrap_terraform_cli` (aliases
  `wrap_terraform_subprocess`, `wrap_terraform_sink`) gates Terraform CLI
  invocations (`terraform.plan`, `terraform.apply`, `terraform.destroy`) before
  they reach the runner. `allowed_envs` gates the environment; `arg_constraints`
  can constrain `workspace` and `plan_sha256`. For `apply`, the wrapper
  requires the plan file and runs `terraform show -json <planFile>` itself; the
  resulting full `terraform show -json`
  plan output is RFC 8785-canonicalized and SHA-256 hashed into `plan_sha256`
  for `apply`, so a drifted or tampered plan fails closed
  (`payload_hash_mismatch`). Unknown verbs fail with
  `unknown_terraform_operation`; detached mandate replay returns
  `mandate_replay_detected`. No Terraform or cloud SDK import is required.

  ```python
  from cxp_gate import wrap_terraform_cli

  terraform = wrap_terraform_cli(run_terraform, gate_options)
  terraform(["plan", "-out=tfplan"])
  terraform({"args": ["apply", "tfplan"], "planJson": plan_json, "workspace": "staging"})
  # Drifted plans or out-of-scope workspaces raise CxpAdapterDeniedError.
  ```

- **AWS SDK control-plane execution sink** — `wrap_aws_request` (alias
  `wrap_aws_sink`) gates AWS SDK-style calls (`aws.<service>.<operation>`)
  before they reach the runner. `allowed_envs` gates the environment;
  `arg_constraints` can constrain `service`, `operation`, `region`, `resource`,
  and `mutation_sha256`. Mutating operations require an explicit `resource`;
  request `params` are RFC 8785-canonicalized and SHA-256 hashed into
  `mutation_sha256`, so a drifted or tampered request fails closed
  (`payload_hash_mismatch`). Unknown operations fail with
  `unknown_aws_operation`, malformed params with `invalid_aws_params`, and
  missing resources with `missing_aws_resource`; detached mandate replay returns
  `mandate_replay_detected`. No AWS SDK import is required.

  ```python
  from cxp_gate import wrap_aws_request

  aws = wrap_aws_request(run_aws, gate_options)
  out = aws({"service": "s3", "operation": "GetObject", "params": {"Bucket": "b", "Key": "k"}})
  # Unlisted operations or mismatched resources raise CxpAdapterDeniedError.
  ```

- **HTTP transport-gate proxy** — `create_cxp_proxy_server` enforces detached
  mandates on inbound `mcp`, `openapi`, `raw-json`, and `passthrough` routes;
  `create_cxp_fetch_agent` and `wrap_proxy_fetch` intercept outbound fetch-like
  calls before they leave the process. Compact `X-CXP-Mandate-SHA256` headers
  carry only the digest; hybrid signatures never ride headers. Missing or
  tampered mandates, predicate violations, and replays fail closed
  (`missing_cxp_mandate`, `mandate_sha256_mismatch`, `mandate_replay_detected`).

  ```python
  from cxp_gate import create_cxp_proxy_server

  proxy = create_cxp_proxy_server({
      "upstreamUrl": "https://api.example.com",
      "routes": [{"path": "/v1/refund", "kind": "raw-json", "tool": "refund",
                  "contract": {"tool": "refund", "predicates": [
                      {"path": "amount_usd", "op": "lte", "value": 100}]}}],
      **gate_options,
  })
  # Denied requests return 403 with X-CXP-Reason and a signed receipt digest.
  ```

Runnable examples live under [`examples/crewai`](https://github.com/cxp-oss/cxp/tree/main/examples/crewai),
[`examples/openai-agents`](https://github.com/cxp-oss/cxp/tree/main/examples/openai-agents),
[`examples/langgraph`](https://github.com/cxp-oss/cxp/tree/main/examples/langgraph),
[`examples/k8s`](https://github.com/cxp-oss/cxp/tree/main/examples/k8s),
[`examples/postgres`](https://github.com/cxp-oss/cxp/tree/main/examples/postgres),
[`examples/stripe`](https://github.com/cxp-oss/cxp/tree/main/examples/stripe),
[`examples/terraform`](https://github.com/cxp-oss/cxp/tree/main/examples/terraform),
[`examples/aws`](https://github.com/cxp-oss/cxp/tree/main/examples/aws), and
[`examples/proxy`](https://github.com/cxp-oss/cxp/tree/main/examples/proxy).

`cxp-py` carries core parity with the `@cxp-js/*` packages in one distribution:

- **Merkle ledger** — RFC 6962/9162 SHA-256 trees, inclusion and consistency proofs, hybrid Signed Tree Heads, witness quorum, and split-view detection (`build_merkle_tree`, `generate_inclusion_proof`, `verify_inclusion_proof`, `generate_consistency_proof`, `verify_consistency_proof`, `sign_tree_head`, `verify_tree_head`, `verify_sth_with_witnesses`, `detect_sth_split_view`).
- **Verification SDK** — CXP-001 principal discovery, SSRF guards, key epochs, and offline verification of receipts, ledger entries, and webhooks (`fetch_discovery_document`, `validate_discovery_document`, `verify_execution_receipt_with_discovery`, `verify_ledger_with_discovery`, `verify_webhook_with_discovery`).
- **Distributed stores** — Redis RESP and PostgreSQL wire-protocol nonce, velocity, and tool-gate reservation stores with no extra runtime dependency (`create_redis_stores`, `create_postgres_stores`).
- **Co-signing and CLI** — `cosign_execution_mandate`, plus symmetric `cxp demo`, `init`, `sign`, `inspect`, `verify receipt|ledger|webhook`, and `wrap` commands (also reachable as `python -m cxp_gate ...` and the standalone `cxp-verify` entrypoint), and the Python-only `cxp stdio --mode audit|enforce|lockdown` proxy.

## CLI

```sh
pip install cxp-py
cxp demo --fast
cxp init --pq compliance --kid agent_bot --out key.json
cxp sign --key key.json --tool issue_refund --args '{"amount_usd":120}' --ttl-seconds 60
cxp verify receipt --receipt receipt.json --principals principals.json --mode live
cxp wrap --store memory --pq compliance -- your-mcp-server --flag
```

`cxp demo` is the interactive three-act allow/deny/offline-verification demo
(`--fast`, `--json`, `--no-color`, `--pq compliance|cnsa20`), runnable from a
clone as `python examples/demo/main.py` (see
[`examples/demo`](https://github.com/cxp-oss/cxp/tree/main/examples/demo)).

**TypeScript-only adapter:** the Vercel AI SDK adapter
(`@cxp-js/adapters/vercel-ai`) ships in `@cxp-js/adapters` only. Python ships the
MCP, Claude, LangGraph, OpenAI Agents, CrewAI, HTTP transport-gate proxy
(`create_cxp_proxy_server`, `create_cxp_fetch_agent`, `resolve_detached_mandate`,
`wrap_proxy_fetch`), and cloud/database/payment sink adapters; the CrewAI hook
adapter (`cxp_gate.adapters.crewai`) is Python-only. LangGraph helpers are
importable from `cxp_gate.adapters.langgraph` as well as the top-level
`cxp_gate` package. See
[`examples/langgraph`](https://github.com/cxp-oss/cxp/tree/main/examples/langgraph)
and [`examples/proxy`](https://github.com/cxp-oss/cxp/tree/main/examples/proxy)
for the shared TS/Python quickstarts.

Full documentation, the wire specification (CXP-001), and the TypeScript counterparts are at <https://cxp.dev/docs/python>.

Runtime dependencies: **none**. `cxp-py` builds on Python standard-library primitives (`ctypes` OpenSSL 3 `libcrypto` for classical curves and optional native ML-DSA, plus an in-house FIPS 204 pure-Python ML-DSA-65/87 fallback). Install the optional extra `cxp-py[fast]` (`cryptography>=51.0.1`) for native ML-DSA acceleration. CXP is vendor-neutral and model-provider-neutral.

## Development / running tests

The test suite runs with zero third-party packages. An optional `cxp-py[fast]` install only accelerates native ML-DSA when the OS OpenSSL is older than 3.5:

```bash
python3 -m venv .venv
.venv/bin/python -m unittest discover -s tests -v
```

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

## Links

- Source repository: <https://github.com/cxp-oss/cxp>
- PyPI package: <https://pypi.org/project/cxp-py/>
- TypeScript packages: [`@cxp-js/*` on npm](https://www.npmjs.com/package/@cxp-js/gate)
- Changelog: <https://github.com/cxp-oss/cxp/blob/main/CHANGELOG.md> · Latest: 0.5.0
- Issues: <https://github.com/cxp-oss/cxp/issues>
- Discussions: <https://github.com/cxp-oss/cxp/discussions>
