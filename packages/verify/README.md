# @cxp-js/verify

**One sentence:** check a receipt, ledger, or webhook signature against published keys offline — no server, no network trust required.

Offline forensic verifier for [CXP (Cryptographic eXecution Profile)](https://cxp.dev)
artifacts: CXP-001 execution receipts, Merkle ledgers and signed tree heads,
legacy webhook signatures, all resolved against a published
`/.well-known/cxp-principals.json` discovery document with key-epoch and
revocation checks.

Zero third-party runtime dependencies. Node.js 22+.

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
npm install @cxp-js/verify
```

Check any receipt from disk against published keys, with no shared state with the
gate and no trust in its word:

```bash
npx --package @cxp-js/verify cxp-verify receipt --receipt execution-receipt.json \
  --principals-url https://cxp.dev/.well-known/cxp-principals.json
```

## Why a separate verifier

The gate decides; the verifier audits. It runs with no shared state with the gate
— no database, no cache, no trust in the gate's own word — so an incident
reviewer, a customer, or an auditor can check a receipt from a file on disk
against keys published at a URL.

## CLI

```bash
# Verify one execution receipt against published keys
npx --package @cxp-js/verify cxp-verify receipt \
  --receipt execution-receipt.json \
  --principals-url https://cxp.dev/.well-known/cxp-principals.json

# Verify a signed tree head plus inclusion / consistency proofs
npx --package @cxp-js/verify cxp-verify ledger \
  --sth sth.json --inclusion inc.json --leaf leaf.json --consistency cons.json \
  --principals cxp-principals.json
```

Exit code `0` means every cryptographic check passed; `1` means it did not. The
result is also printed as JSON, so it can be piped into a script. Use
`--principals` with a pin to verify fully offline.

## Library

```js
import { verifyExecutionReceiptWithDiscovery } from "@cxp-js/verify";

const result = await verifyExecutionReceiptWithDiscovery({
  receipt,
  discoveryUrl: "https://cxp.dev/.well-known/cxp-principals.json",
});

result.valid;   // false if any signature, epoch, or revocation check fails
```

Also exported: `verifyLedgerWithDiscovery` (STH + proofs, optionally against a
previous head for consistency), `verifyWebhookWithDiscovery` (inline or detached
webhook signatures), `fetchDiscoveryDocument`, `validateDiscoveryDocument` and
`evaluateDiscoveryKeyEpoch` for pinning and pre-flight checks.

## Checks performed

- Canonical payload hash matches the signed `payload_sha256`.
- ECDSA P-256 *and* ML-DSA-65 both verify on hybrid artifacts — a valid P-256
  signature alone is insufficient, and a malformed ML-DSA signature is a failure,
  not a skip.
- The signing key is present in the discovery document, is of the principal class
  the artifact claims, and holds the algorithm its class requires.
- Key epochs: the signature timestamp falls inside `not_before` … `not_after`,
  and the key is not revoked at that time.
- Self-signed or loopback discovery documents are rejected by default
  (`isPrivateOrReservedHost`), so a compromised gate cannot serve the keys that
  vouch for it.
- Merkle: proof structure, root equality, and consistency against a previous STH.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/gate`, `@cxp-js/merkle`, `@cxp-js/sign`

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
