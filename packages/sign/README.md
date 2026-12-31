# @cxp-js/sign

**One sentence:** sign with ECDSA P-256 and post-quantum ML-DSA-65 together, so a forged signature needs breaking both at once.

Hybrid dual-signing SDK for [CXP (Cryptographic eXecution Profile)](https://cxp.dev):
ECDSA P-256 **and** NIST FIPS 204 ML-DSA-65, verified under strict logical AND,
plus ML-DSA-87 for CNSA 2.0 witness signatures.

Built only on `node:crypto` — the ML-DSA implementation is in-house, so the
package has no third-party runtime dependencies. Node.js 22+ (SHAKE128/256 via
`createHash('shake256')`).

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

```bash
npm install @cxp-js/sign
```

Sign one object in two lines — CXP binds every permission to the canonical bytes
with both a classical and a post-quantum signature:

```js
import { generateKeyPair, signCanonicalObject } from "@cxp-js/sign";
const kp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "agent:planner" });
const { canonical, sha256, sigs } = signCanonicalObject("CXP-MANDATE/1.0\n", { tool: "deploy" }, kp.privateKey);
```

## Why dual signatures

A P-256 key on a server is harvest-now-decrypt-later material: the traffic is
already recorded, and the signature can be forged once a quantum computer
reaches the key. A lattice signature that has not been through a decade of
cryptanalysis is the opposite risk. CXP requires both, so an attacker must break
the pair, not the weaker half.

Per-principal-class requirements are enforced by the gate, not by this library:

| Principal | Required algorithm |
|---|---|
| `ai-agent`, `ci-runner`, `external-saas` | `hybrid-ecdsa-p256-mldsa65` |
| `human` approver (hardware-bound) | `ecdsa-p256` |
| `witness` | `hybrid-ecdsa-p384-mldsa87` |

## Usage

```js
import {
  generateKeyPair,
  signCanonicalObject,
  verifyCanonicalObject,
} from "@cxp-js/sign";

const kp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "agent:planner" });

const body = { tool: "deploy", env: "staging" };
const { canonical, sha256, sigs } = signCanonicalObject("CXP-MANDATE/1.0\n", body, kp.privateKey);

verifyCanonicalObject("CXP-MANDATE/1.0\n", body, sigs, kp.publicKey).valid;
// => true
```

`signPayload` / `verifyPayload` handle the HTTP form: compact `X-CXP-*` headers
when the serialized headers fit `maxHeaderBytes` (default 4096), and an automatic
fallback to a CXP-001 detached receipt when they do not.

```js
import { signPayload } from "@cxp-js/sign";

const signed = signPayload(body, kp.privateKey);
if (signed.mode === "detached") {
  // send signed.receipt alongside the body; the headers stay at ~181 bytes
}
```

## Guarantees

- The signing input is domain-separated, so a signature for one CXP object type
  cannot be replayed as another.
- Every signature set is bound to the canonicalized body hash; verification
  recomputes it and fails closed on mismatch.
- `verifyCanonicalObject` returns `{ valid: false, error }` rather than throwing
  on malformed input — gate code paths must not be able to crash into an allow.
- The header budget is measured on serialized bytes, not characters.

## Subpaths

- `@cxp-js/sign/ml-dsa-65` — the ML-DSA-65 primitive on its own.
- `@cxp-js/sign/ml-dsa-87` — ML-DSA-87 for witness/CNSA 2.0 archives.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/canonicalize`, `@cxp-js/gate`, `@cxp-js/merkle`, `@cxp-js/verify`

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
