<div align="center">

# CXP — Cryptographic Execution Profile

**Stop a prompt-injected AI agent from executing a tool call it was never authorized to make — and get an offline-verifiable cryptographic receipt proving it.**

[![npm](https://img.shields.io/npm/v/@cxp-js/gate?label=%40cxp-js%2Fgate&color=cb3837)](https://www.npmjs.com/package/@cxp-js/gate)
[![PyPI](https://img.shields.io/pypi/v/cxp-py?label=cxp-py&color=3775a9)](https://pypi.org/project/cxp-py/)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0%20third--party-16a34a)](./scripts/check-zero-deps.sh)
[![KAT Conformance](https://img.shields.io/badge/cross--lang%20KATs-80%20passing-0284c7)](./specs/conformance)
[![IETF Drafts](https://img.shields.io/badge/IETF-2%20Internet--Drafts-6d28d9)](./specs)
[![Provenance](https://img.shields.io/badge/provenance-Sigstore%20%2B%20PEP%20740-0f766e)](https://github.com/cxp-oss/cxp/actions/workflows/publish.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Docs & Quickstart](https://cxp.dev/docs) · [Live Playground](https://cxp.dev) · [Specifications (CXP-001 & IETF Drafts)](./specs) · [14 Adapter Examples](./examples) · [Roadmap](./ROADMAP.md)

</div>

---

## Why CXP?

Prompt guardrails are probabilistic. Standing API keys are over-privileged. When an AI agent is prompt-injected, it can ask for anything—a `$5,000` refund, `DROP TABLE users`, or a wildcard IAM role.

**CXP enforces authorization outside the model** with deterministic, cryptographically verified permissions before your tool handler ever runs:

```text
Prompt-Injected Agent                  CXP Gate (in-process or stdio/HTTP)                Tool Handler
─────────────────────                  ───────────────────────────────────                ────────────
refund({ amount_usd: 5000 })  ───────▶ 1. Canonicalize (RFC 8785 JCS)                     (never called)
                                       2. Verify hybrid sig (ECDSA P-256 + ML-DSA-65)
                                       3. Check delegation scope, nonce, TTL & spend cap
                                       4. DENY: amount_cap_exceeded ($5,000 > $50)
                                          └─▶ Emit signed receipt (verifiable offline) ──▶ Audit / Merkle Log

run_sql({ sql: "SELECT 1" })  ───────▶ Checks pass (read-only SQL, valid nonce, in TTL) ─▶ Executes & returns
                                          └─▶ Emit signed ALLOW receipt ─────────────────▶ Audit / Merkle Log
```

### Before vs. After CXP

| Attack Vector | Without CXP (Prompt Guardrail + Static Key) | With CXP (`protectMcpServer` / `cxp wrap`) |
|---|---|---|
| **Prompt-injected `$5,000` refund** | Model ignores system prompt; API key allows refund | **`DENY amount_cap_exceeded`** before handler runs + signed receipt |
| **Rapid-fire `$49 × 100` spend loop** | Each call looks under per-call threshold | **`DENY velocity_spend_exceeded`** via atomic rolling-window tracker |
| **SQL injection (`WITH x AS (...) DELETE`)** | Naive regex missed CTE/comment-obfuscated DML | **`DENY policy_predicate_failed:sql:not_regex`** (comment/CTE-aware fail-closed check) |
| **Sub-agent privilege escalation** | Child agent reuses parent's broad credentials | **`DENY delegation_widening`** (`child_scope ⊆ parent_scope` enforced at every hop) |
| **Replayed tool authorization** | Captured request succeeds twice | **`DENY mandate_replay_detected`** (single-use atomic nonce + short TTL) |

> **No new token format. Zero custody. Zero SaaS lock-in.**
> CXP profiles OAuth Rich Authorization Requests (RAR) and SD-JWT, adding deterministic tool-call enforcement, hybrid post-quantum signatures, and tamper-evident execution receipts. No accounts, no hosted control plane, and no private keys ever leave your environment.

---

## Try It in 10 Seconds

Run the interactive three-act allow/deny/offline-verification demo—no code to write, no MCP server to wire up:

```bash
# Node.js 22+
npx @cxp-js/cli demo --fast

# Python 3.11+
pip install cxp-py && python -m cxp_gate demo --fast
```

The demo runs a `$50` refund cap and read-only SQL policy against real handlers, proves `handler_executed: false` on every denial, and verifies the signed receipts offline—including rejecting a tampered receipt. Pass `--json` for NDJSON output, `--no-color` for pipes, or `--pq cnsa20` for `ECDSA P-384 + ML-DSA-87`.

## Try It in 30 Seconds

### TypeScript / Node.js 22+ (zero third-party runtime dependencies)

```bash
npm install @cxp-js/adapters
```

```ts cxp-snippet
import { protectMcpServer } from "@cxp-js/adapters";

const server = await protectMcpServer(
  {
    refund: ({ amount_usd }) => ({ refunded: amount_usd }),
    run_sql: ({ sql }) => ({ rows: [{ ok: true, sql }] }),
  },
  {
    store: "memory",
    pqMode: "compliance",
    budgetUsd: 50,
    tools: {
      refund: { maxAmountUsd: 50 },
      run_sql: { allowSql: "read" },
    },
  }
);

const blocked = await server.callTool("refund", { amount_usd: 5000, env: "default" });
const sqlDrop = await server.callTool("run_sql", { sql: "DROP TABLE users", env: "default" });
const allowed = await server.callTool("run_sql", { sql: "SELECT 1", env: "default" });

console.log("refund:", blocked.decision, blocked.reason, blocked.receipt_sha256);
console.log("sql:   ", sqlDrop.decision, sqlDrop.reason);
console.log("select:", allowed.decision);
```

**Exact output:**
```text
refund: DENY amount_cap_exceeded 2e17075e8d0b157db299ca8e31d6ee72bcdba2f572e04b03178dc990ff1f645e
sql:    DENY policy_predicate_failed:sql:not_regex
select: ALLOW
```
*Neither `refund` nor `DROP TABLE` ever executed. Every decision produces a self-contained receipt verifiable offline via `verifyExecutionReceipt`.*

### Python 3.11+ (zero third-party runtime dependencies)

```bash
pip install cxp-py
# Optional native ML-DSA accelerator on OpenSSL < 3.5:
# pip install 'cxp-py[fast]'
```

```python cxp-snippet
from cxp_gate import protect_mcp_server

server = protect_mcp_server(
    {
        "refund": lambda args: {"refunded": args["amount_usd"]},
        "run_sql": lambda args: {"rows": [{"ok": True, "sql": args["sql"]}]},
    },
    store="memory",
    pq_mode="compliance",
    budget_usd=50,
    tools={
        "refund": {"maxAmountUsd": 50},
        "run_sql": {"allowSql": "read"},
    },
)

res = server.call_tool("refund", {"amount_usd": 5000, "env": "default"})
print(res["decision"], res["reason"], res["receipt_sha256"])
# DENY amount_cap_exceeded <sha256> — the handler never ran
```

### Wrap Any Existing MCP Server (Zero Code Changes)

```bash
# Node 22+
npx @cxp-js/cli wrap --store memory --pq compliance -- your-mcp-server --flag

# Python 3.11+
python -m cxp_gate.cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

Signs outbound JSON-RPC `tools/call` frames in `params._meta.cxp_mandate` and passes lifecycle frames through untouched. For production multi-instance deployments, swap `--store memory` for `redis://…` or `postgresql://…` (fail-closed DSN validation on startup).

### Run Shipped Quickstarts Locally (No Install Required)

```bash
git clone https://github.com/cxp-oss/cxp.git && cd cxp
node examples/demo/main.ts                 # Node 22+ interactive demo
python examples/demo/main.py               # Python 3.11+ interactive demo
node examples/quickstart-ts/main.ts        # Node 22+ native TypeScript
python examples/quickstart-py/main.py      # Python 3.11+
```

---

## Engineering & Security Proof Points

- **Zero third-party runtime dependencies** across all 8 `@cxp-js/*` npm packages (built on `node:crypto`, Web Crypto, and native ESM) and `cxp-py` (stdlib `ctypes` OpenSSL 3 `libcrypto` plus a FIPS 204 pure-Python ML-DSA fallback, with optional `cxp-py[fast]` acceleration). Verified by [`scripts/check-zero-deps.sh`](./scripts/check-zero-deps.sh).
- **Two active IETF Internet-Drafts** in [`specs/`](./specs):
  - [`draft-chambers-cxp-profile-01`](./specs/draft-chambers-cxp-profile-01.xml) — Cryptographic Execution Profile (CXP-001)
  - [`draft-chambers-agent-tool-gate-01`](./specs/draft-chambers-agent-tool-gate-01.md) — Server-bound Agent Tool-Call Gate
- **80 cross-language Known-Answer Tests (KATs)** in [`specs/conformance/`](./specs/conformance) and [`specs/kat/`](./specs/kat) verifying byte-for-byte parity between TypeScript and Python.
- **14 adversarial security test suites** (`examples/*/security/attack.{ts,py}`) proving fail-closed denial against scope escalation, spend loops, replay, algorithm downgrade, and tampered receipts.
- **Supply-chain provenance**: every release is built and attested in CI with **npm Sigstore provenance** and **PyPI PEP 740 attestations**.

---

## Integrations & Adversarial Security Tests

Every adapter wraps native framework/client shapes with zero SDK lock-in and ships a runnable quickstart, a production `deploy/` stack (Docker Compose + Caddy), and an adversarial attack suite you can run directly with Node 22+ or Python:

| Category | Integration | TS / Python Entrypoint | Quickstart | Adversarial Attack Test |
|---|---|---|---|---|
| **Agent / MCP** | **MCP Server** | `protectMcpServer` · `protect_mcp_server` | [`examples/mcp`](examples/mcp) | [`attack.ts`](examples/mcp/security/attack.ts) |
| **Agent / MCP** | **Claude Tool Use** | `@cxp-js/adapters/claude` · `create_claude_tool_loop` | [`examples/claude`](examples/claude) | [`attack.ts`](examples/claude/security/attack.ts) |
| **Agent / MCP** | **Claude ↔ MCP Bridge** | `createClaudeMcpBridge` · `create_claude_mcp_bridge` | [`examples/claude-mcp`](examples/claude-mcp) | [`attack.ts`](examples/claude-mcp/security/attack.ts) |
| **Framework** | **LangGraph / LangChain** | `@cxp-js/adapters/langgraph` · `wrap_langgraph_tool` | [`examples/langgraph`](examples/langgraph) | [`attack.ts`](examples/langgraph/security/attack.ts) · [`attack.py`](examples/langgraph/security/attack.py) |
| **Framework** | **OpenAI Agents SDK** | `@cxp-js/adapters/openai-agents` · `wrap_openai_agents_tool` | [`examples/openai-agents`](examples/openai-agents) | [`attack.ts`](examples/openai-agents/security/attack.ts) · [`attack.py`](examples/openai-agents/security/attack.py) |
| **Framework** | **Vercel AI SDK** | `@cxp-js/adapters/vercel-ai` *(TS)* | [`examples/vercel-ai`](examples/vercel-ai) | [`attack.ts`](examples/vercel-ai/security/attack.ts) |
| **Framework** | **CrewAI** | `protect_crewai_agent` *(Python global hooks)* | [`examples/crewai`](examples/crewai) | [`attack.py`](examples/crewai/security/attack.py) |
| **Multi-Agent** | **Sub-Agent Handoff** | `@cxp-js/adapters/handoff` · `attenuate_sub_agent_handoff` | [`examples/handoff`](examples/handoff) | [`attack.ts`](examples/handoff/security/attack.ts) |
| **Gateway** | **HTTP Proxy** | `createCxpProxyServer` · `wrap_proxy_fetch` | [`examples/proxy`](examples/proxy) | [`attack.ts`](examples/proxy/security/attack.ts) · [`attack.py`](examples/proxy/security/attack.py) |
| **Infra / API** | **AWS** | `@cxp-js/adapters/aws` · `wrap_aws_request` | [`examples/aws`](examples/aws) | [`attack.ts`](examples/aws/security/attack.ts) · [`attack.py`](examples/aws/security/attack.py) |
| **Infra / API** | **Kubernetes** | `@cxp-js/adapters/k8s` · `wrap_kubernetes_request` | [`examples/k8s`](examples/k8s) | [`attack.ts`](examples/k8s/security/attack.ts) · [`attack.py`](examples/k8s/security/attack.py) |
| **Infra / API** | **PostgreSQL** | `@cxp-js/adapters/postgres` · `wrap_postgres_query` | [`examples/postgres`](examples/postgres) | [`attack.ts`](examples/postgres/security/attack.ts) · [`attack.py`](examples/postgres/security/attack.py) |
| **Infra / API** | **Stripe** | `@cxp-js/adapters/stripe` · `wrap_stripe_fetch` | [`examples/stripe`](examples/stripe) | [`attack.ts`](examples/stripe/security/attack.ts) · [`attack.py`](examples/stripe/security/attack.py) |
| **Infra / API** | **Terraform** | `@cxp-js/adapters/terraform` · `wrap_terraform_cli` | [`examples/terraform`](examples/terraform) | [`attack.ts`](examples/terraform/security/attack.ts) · [`attack.py`](examples/terraform/security/attack.py) |

Run any attack suite directly from the repo root:
```bash
node examples/mcp/security/attack.ts
node examples/postgres/security/attack.ts
```

---

## Packages

Install from npm (`@cxp-js/*`) or PyPI (`cxp-py`):

| Package | Registry | Purpose |
|---|---|---|
| `@cxp-js/adapters` | [npm](https://www.npmjs.com/package/@cxp-js/adapters) | One-call `protectMcpServer` guard and 13 zero-dependency framework/infra adapters |
| `@cxp-js/cli` | [npm](https://www.npmjs.com/package/@cxp-js/cli) | `cxp demo`, `cxp wrap` stdio MCP wrapper + `init`, `sign`, `inspect`, and offline `verify` |
| `@cxp-js/gate` | [npm](https://www.npmjs.com/package/@cxp-js/gate) | Mandates, monotonic delegation, spend/velocity limits, circuit breakers, receipts, gate-00 evaluator |
| `@cxp-js/gate-store` | [npm](https://www.npmjs.com/package/@cxp-js/gate-store) | Atomic distributed nonce & spend-velocity stores over native Redis RESP and PostgreSQL v3 wire protocols |
| `@cxp-js/verify` | [npm](https://www.npmjs.com/package/@cxp-js/verify) | Offline receipt verification and discovery-aware key-epoch checks |
| `@cxp-js/sign` | [npm](https://www.npmjs.com/package/@cxp-js/sign) | Hybrid ECDSA P-256 + NIST FIPS 204 ML-DSA-65/87 signing & compact 181-byte HTTP headers |
| `@cxp-js/canonicalize` | [npm](https://www.npmjs.com/package/@cxp-js/canonicalize) | Deterministic RFC 8785 (JCS) canonicalizer rejecting duplicate keys and non-finite numbers |
| `@cxp-js/merkle` | [npm](https://www.npmjs.com/package/@cxp-js/merkle) | Append-only receipt ledgers, inclusion/consistency proofs, and signed tree heads |
| `cxp-py` | [PyPI](https://pypi.org/project/cxp-py/) | Full-parity Python SDK (`cxp_gate`), CrewAI hooks, `cxp demo`/`cxp wrap` CLI, Redis/Postgres stores, adapters |

---

## Security Model in Brief

- **RFC 8785 Canonicalization** runs before every hash, mandate binding, delegation hop, and receipt commitment. Ambiguous JSON fails closed.
- **Per-Principal-Class Cryptography (No Downgrade)**:
  - Machine principals (`ai-agent`, `ci-runner`, `external-saas`): **required** hybrid `ECDSA P-256 + ML-DSA-65` under strict logical **AND**.
  - `human` approvers: hardware-bound `ecdsa-p256` only (WebAuthn/Passkey, YubiKey/PIV, HSM) with short TTLs.
  - `witness` ledgers: hybrid `ECDSA P-384 + ML-DSA-87` for CNSA 2.0 archival.
- **Strictly Monotonic Delegation**: every hop enforces `child_scope ⊆ parent_scope` across tools, environments, TTL, and spend caps.
- **Compact HTTP Transport**: pointer headers (`X-CXP-Version`, `X-CXP-Mandate-SHA256`, `X-CXP-Principal`) stay within 181 bytes while hybrid signatures travel detached—zero WAF/proxy header bloat.
- **Single-Use & Velocity-Capped**: atomic nonce consumption blocks replay; rolling-window trackers stop rapid-fire spend loops; 5-second circuit breakers fail closed immediately.

Read the full specification in [`specs/cxp-001.rfc.md`](./specs/cxp-001.rfc.md) or security disclosure policy in [`SECURITY.md`](./SECURITY.md).

---

## Contributing & Community

We welcome new framework adapters, cross-language KAT vectors, spec feedback, and security reviews.

- **Want to contribute?** Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) and browse [`good first issue`](https://github.com/cxp-oss/cxp/labels/good%20first%20issue).
- **Need an adapter or want to discuss CXP-001?** Open an [Adapter Request](https://github.com/cxp-oss/cxp/issues/new?template=adapter_request.yml) or start a [GitHub Discussion](https://github.com/cxp-oss/cxp/discussions).
- **Release process, build verification, and optional GitHub Packages mirrors (`@cxp-oss/*`):** see [`RELEASING.md`](./RELEASING.md).
- **Changes and release history:** see [`CHANGELOG.md`](./CHANGELOG.md).
- **Interactive playground & full documentation:** <https://cxp.dev>

## License

MIT — see [`LICENSE`](LICENSE).
