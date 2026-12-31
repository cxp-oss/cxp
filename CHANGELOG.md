# Changelog

All notable changes to CXP are documented in this file. Releases are cut from
signed `v*` tags and published from CI with npm Sigstore provenance and PyPI
PEP 740 attestations.

## 0.5.0

### Added
- `cxp demo` interactive three-act allow/deny/offline-verification walkthrough
  in `@cxp-js/cli` and `cxp-py`, with `--fast`, `--json`, `--no-color`, and
  `--pq compliance|cnsa20` flags. Runnable from a clone via
  `examples/demo/main.ts` and `examples/demo/main.py`.
- Python zero-dependency runtime: `cxp-py` now declares `dependencies = []` and
  builds on stdlib `ctypes` OpenSSL 3 `libcrypto` with a pure-Python FIPS 204
  ML-DSA fallback. `cxp-py[fast]` remains available as an optional native
  accelerator.
- `CONTRIBUTING.md`, `RELEASING.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`,
  `CHANGELOG.md`, and GitHub issue/PR templates.

### Changed
- ML-DSA backend diagnostics are emitted only when `CXP_DEBUG=1`, keeping CLI
  and demo output clean for pipes and screenshots.

## 0.4.1

- Published all eight `@cxp-js/*` npm packages with Sigstore provenance and
  `cxp-py` to PyPI with PEP 740 attestations.
- Added the one-call `protectMcpServer` / `protect_mcp_server` guards and
  zero-code `cxp wrap` stdio MCP wrapper.
- Expanded adapter coverage and adversarial security suites across agent
  frameworks, MCP transports, and infrastructure/API targets.
- Added native Redis RESP and PostgreSQL v3 wire-protocol stores for atomic
  replay prevention and rolling-window spend/velocity caps.
