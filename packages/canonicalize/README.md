# @cxp-js/canonicalize

**One sentence:** turn any JSON object into the exact same bytes on every runtime, so signatures and receipts actually verify.

RFC 8785 (JSON Canonicalization Scheme) reference implementation for
[CXP (Cryptographic eXecution Profile)](https://cxp.dev) — the deterministic
serialization every CXP hash, signature, mandate binding and receipt commitment
is computed over.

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

No third-party runtime dependencies. Node.js 22+.

```bash
npm install @cxp-js/canonicalize
```

One function turns any JSON object into the exact bytes CXP signs and hashes:

```js
import { canonicalize } from "@cxp-js/canonicalize";
canonicalize({ b: 1, a: [2, -0, 1e21] });
// => '{"a":[2,0,1e+21],"b":1}'
```

## Usage

```js
import { canonicalize } from "@cxp-js/canonicalize";

canonicalize({ b: 1, a: [2, -0, 1e21] });
// => '{"a":[2,0,1e+21],"b":1}'
```

`canonicalizeToBytes()` returns the UTF-8 buffer directly, which is what you
want when feeding a digest:

```js
import { createHash } from "node:crypto";
import { canonicalizeToBytes } from "@cxp-js/canonicalize";

const digest = createHash("sha256").update(canonicalizeToBytes(mandateBody)).digest();
```

## Guarantees

- Key order follows RFC 8785 §3.2.3 (UTF-16 code unit ordering), not locale order.
- Numbers use the ECMAScript `Number.prototype.toString` algorithm required by
  §3.2.2.3, including the `-0` → `0` and `1e21` exponent forms.
- Strings are escaped per the RFC's minimum set; lone surrogates are rejected.
- `BigInt`, functions, symbols, circular structures and non-finite numbers throw
  instead of silently producing a hash that would not reproduce.
- Nesting depth is bounded, so a hostile payload fails closed rather than
  exhausting the stack.

Ambiguous input is an error by design: a canonicalization function that guesses
turns a signature check into a coin flip.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/sign`, `@cxp-js/gate`
- Python counterpart: `cxp-py`
- [Changelog](https://github.com/cxp-oss/cxp/blob/main/CHANGELOG.md) · Latest: 0.5.0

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

MIT licensed.
