# CXP Public Roadmap

CXP prioritizes deterministic security, zero third-party runtime dependencies, and vendor-neutral open standards.

## Shipped (`v0.4.x`)
- 8 zero-dependency `@cxp-js/*` npm packages (Sigstore provenance) and `cxp-py` on PyPI (PEP 740 attestations)
- `protectMcpServer` / `protect_mcp_server` one-call guards & `cxp wrap` zero-code stdio MCP wrapper
- 14 framework & infra adapters (MCP, Claude, LangGraph, OpenAI Agents, Vercel AI, CrewAI, HTTP proxy, AWS, K8s, Postgres, Stripe, Terraform, sub-agent handoff)
- Native Redis RESP and PostgreSQL v3 wire-protocol distributed stores (`@cxp-js/gate-store` & `cxp-py`)
- Hybrid ECDSA P-256 + NIST FIPS 204 ML-DSA-65/87 signing, RFC 8785 canonicalization, Merkle receipt ledgers
- 80 cross-language KATs and two IETF Internet-Drafts (`draft-chambers-cxp-profile-01`, `draft-chambers-agent-tool-gate-01`)

## Shipped (`v0.5.x` — Developer Experience, Zero-Dep Python & Ecosystem)
- Zero third-party runtime dependencies in `cxp-py` (`dependencies = []` via stdlib `ctypes` OpenSSL 3 `libcrypto` + pure-Python FIPS 204 ML-DSA-65/87 fallback, with optional `cxp-py[fast]` extra)
- `cxp demo` interactive 10-second adversarial attack demo in both Node (`@cxp-js/cli`) and Python (`cxp-py`)
- Native Node.js `node:crypto` ML-DSA fast-path detection with silent fallback (noisy startup log gated behind `CXP_DEBUG=1`)

## Next (`v0.5.x`+ — Ecosystem & Hardware Roots)
- [ ] Streamable-HTTP MCP transport middleware parity (`X-CXP-Mandate-SHA256` 181-byte compact header + detached envelope)
- [ ] Community adapters: PydanticAI, AutoGen/AG2, Google ADK, GitHub API, and Slack destructive-action guard
- [ ] WebAuthn / Passkey human-approval reference helper for hardware-bound `ecdsa-p256` root grants

## Horizon (`v0.6.x` — Standards & Multi-Language SDKs)
- [ ] IETF `-02` revisions incorporating WIMSE / OAuth working group feedback
- [ ] Go (`cxp-go`) and Rust (`cxp-rs`) conformance-checked verifier & gate crates passing all 80 KATs
- [ ] Witness transparency log gossip & split-view equivocation detection CLI (`cxp verify gossip`)
- [ ] OpenTelemetry / structured audit-log receipt exporter (zero external runtime deps)

Have a priority request? [Open an Adapter Request](https://github.com/cxp-oss/cxp/issues/new?template=adapter_request.yml) or join [GitHub Discussions](https://github.com/cxp-oss/cxp/discussions).
