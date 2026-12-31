# Contributing to CXP

Thank you for helping make AI-agent execution deterministic and verifiable.

CXP is MIT-licensed, vendor-neutral, and ships two parity implementations: TypeScript/ESM (`packages/*`, Node 22+) and Python (`packages/python`, Python 3.11+).

## Ground Rules (Please Read Before Opening a PR)

1. **Zero third-party runtime dependencies:** All `@cxp-js/*` packages keep `"dependencies": {}` (same-version `@cxp-js/*` siblings only). `cxp-py` declares `dependencies = []`; optional `cxp-py[fast]` installs `cryptography>=51.0.1` as a native ML-DSA accelerator. Verify with `./scripts/check-zero-deps.sh`.
2. **Fail-closed defaults:** Ambiguous JSON, missing policy fields, unknown algorithms, or weak/classical machine algorithms must deny—never silently fall back.
3. **Vendor neutrality:** Wire specifications (`specs/`) must never hardcode a model provider or cloud vendor.
4. **Cross-language parity:** Protocol changes require matching TypeScript + Python tests and deterministic Known-Answer Test (KAT) vectors.

## Local Setup

```bash
# 1. Verify zero third-party runtime dependencies
./scripts/check-zero-deps.sh

# 2. Run TypeScript test suite (Node 22+, native type stripping—no build step)
node --test packages/*/test/*.test.ts

# 3. Run Python test suite (zero third-party packages required)
PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests -t packages/python/tests -v

# 4. Run cross-language conformance checks
./scripts/conformance-check.sh
```

## How to Add a New Framework or Infra Adapter

Adapters follow a 4-part parity checklist across TypeScript (`@cxp-js/adapters/<name>`) and Python (`cxp_gate.adapters.<name>`):

1. **Implementation & Unit Tests**
   - TS: `packages/adapters/src/<name>.ts` + `packages/adapters/test/<name>.test.ts` (export subpath in `packages/adapters/package.json`).
   - Python: `packages/python/cxp_gate/adapters/<name>.py` + `packages/python/tests/test_<name>.py`.
   - Must wrap the framework's native shapes without importing the framework as a runtime dependency.
2. **Runnable Examples & Adversarial Security Test**
   - `examples/<name>/main.{ts,py}` — minimal quickstart.
   - `examples/<name>/security/attack.{ts,py}` — proves fail-closed denial on scope escalation, replay, spend cap, and tampered receipts.
   - `examples/<name>/deploy/` — portable Docker Compose + Caddy stack using `example.com` placeholders only.
3. **Documentation**
   - Add the subpath row and snippet to `packages/adapters/README.md`, `packages/python/README.md`, and the root `README.md` matrix.
4. **Packaging Gate Probe**
   - Add an import + allow/deny/verify probe in `scripts/publish-check.sh`, then run `./scripts/pack.sh && ./scripts/publish-check.sh`.

## How to Add a Known-Answer Test (KAT) Vector

1. Add canonical or protocol fixtures under `specs/kat/` or `specs/conformance/`.
2. Include both **positive** (valid canonicalization/signature/delegation) and **negative** (duplicate keys, non-finite numbers, algorithm downgrade, widened scope) vectors.
3. Run both TS and Python conformance suites and confirm identical SHA-256 digests and reason codes.

## Security Disclosures

Do **not** open a public issue for security vulnerabilities. Email `security@cxp.dev` per [`SECURITY.md`](./SECURITY.md).

## Maintainer Releases

For packaging, tag validation, npm/PyPI provenance, and `@cxp-oss/*` GitHub Packages mirror instructions, see [`RELEASING.md`](./RELEASING.md).
