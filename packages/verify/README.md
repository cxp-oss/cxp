# @cxp-js/verify

Offline forensic verifier for [CXP (Cryptographic eXecution Profile)](https://cxp.dev)
artifacts: CXP-001 execution receipts, Merkle ledgers and signed tree heads,
legacy webhook signatures, all resolved against a published
`/.well-known/cxp-principals.json` discovery document with key-epoch and
revocation checks.

Zero third-party runtime dependencies. Node.js 22+.

```bash
npm install @cxp-js/verify
```

Check any receipt from disk against published keys, with no shared state with the
gate and no trust in its word:

```bash
npx @cxp-js/verify receipt --receipt execution-receipt.json \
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
npx @cxp-js/verify receipt \
  --receipt execution-receipt.json \
  --principals-url https://cxp.dev/.well-known/cxp-principals.json

# Verify a signed tree head plus inclusion / consistency proofs
npx @cxp-js/verify ledger \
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

- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/gate`, `@cxp-js/merkle`, `@cxp-js/sign`

MIT licensed.
