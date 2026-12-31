# Security Policy

## Scope

CXP (Cryptographic eXecution Profile) is an MIT, vendor-neutral authorization profile and execution-receipt layer for AI-agent tool calls, production API and infrastructure mutations, and CI/CD operations. Its specifications (`CXP-001`) and reference implementations enforce security invariants: fail closed on ambiguous input, bind authorization to exact payload bytes, and keep verification offline.

### Core Cryptographic Guarantees

- **Mandatory Canonicalization**: [RFC 8785] (JSON Canonicalization Scheme — JCS) runs prior to every hash and signature, rejecting duplicate JSON object keys, non-finite numbers, and unpaired UTF-16 surrogates.
- **Per-Principal-Class Algorithms**: Machine principals (`ai-agent`, `ci-runner`, `external-saas`) and witnesses require hybrid dual-signing (`ECDSA-P256` IEEE P1363 + NIST [FIPS 204] `ML-DSA-65`) under strict logical **AND** verification; witnesses may use `ECDSA-P384` + `ML-DSA-87` for CNSA 2.0 archival. Hardware-bound `human` approvals use `ecdsa-p256` only. Algorithm downgrade across a chain is forbidden.
- **Compact Transport**: HTTP pointer headers stay within a 181-byte budget; detached JSON envelopes carry the structured mandate and signature data so implementations avoid 4 KB–8 KB proxy/WAF header bloat.
- **Zero Third-Party Runtime Dependencies**: All `@cxp-js/*` packages maintain `"dependencies": {}` (apart from same-version `@cxp-js/*` siblings) in `package.json` and build exclusively on native runtime primitives (`node:crypto`). `cxp-py` declares `dependencies = []` and builds on Python standard-library primitives (`ctypes` OpenSSL 3 `libcrypto` plus a FIPS 204 pure-Python ML-DSA fallback); optional `cxp-py[fast]` installs `cryptography>=51.0.1` for native ML-DSA acceleration.
- **Backend Selection, Side-Channel Disclosure & Fail-Closed Crypto**: `cxp-py` signs ECDSA P-256/P-384 and Ed25519 exclusively through OpenSSL `libcrypto` C/assembly via stdlib `ctypes` — never hand-rolled Python ECDSA — with optional `cryptography` acceleration. ML-DSA uses native OpenSSL >= 3.5 `EVP_PKEY` support when available; on OpenSSL < 3.5 or unsupported runtimes it falls back to the in-house pure-Python FIPS 204 implementation (and TypeScript falls back to the in-house JS ML-DSA implementation), which is **not strictly constant-time**. For multi-tenant or shared-host signing servers, run OpenSSL >= 3.5 or `pip install 'cxp-py[fast]'`. If no OpenSSL 3.x `libcrypto` (or optional `cryptography`) is available, `cxp-py` **fails closed** with an actionable error (`Install Python from python.org/uv with OpenSSL 3, or run: pip install 'cxp-py[fast]'`) rather than falling back to hand-rolled ECDSA.
- **Fail-Closed Tool Policy Contracts**: Server-bound argument constraints (CXP-001) reject missing required arguments, omitted monetary amounts or environments, over-limit bulk operations, wildcard IAM escalations, and destructive SQL. SQL verb checks normalize comments and whitespace first, and deny DML/DDL even inside `WITH` CTEs.
- **Zero-Custody Boundary**: No endpoint accepts, logs, or stores customer private keys, cloud IAM credentials, API secrets, Terraform state, or raw AI prompts and payloads.
- **Deterministic Known Answer Tests (KATs)**: Every canonicalization, signature, Merkle proof, and key-epoch state transition is covered by reproducible KAT vectors.

## Reporting a Vulnerability

If you discover a cryptographic flaw, specification ambiguity, signature-verification bypass, or implementation vulnerability:

- **Email**: `security@cxp.dev`
- **RFC 9116 Discovery**: `https://cxp.dev/.well-known/security.txt`

Please include:
1. Affected specification section (`CXP-001`) or package (`@cxp-js/canonicalize`, `@cxp-js/sign`, `@cxp-js/merkle`, `@cxp-js/verify`).
2. Minimal proof-of-concept test vector or reproduction steps.
3. Assessment of security impact (e.g., forgery, downgrade, replay, canonicalization differential, or DoS).

We acknowledge receipt within **48 hours** and coordinate disclosure with affected implementers before publishing advisories and updated KAT vectors.
