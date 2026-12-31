# @cxp-js/merkle

**One sentence:** append execution receipts to a tamper-evident log and prove (or disprove) that any entry is in it.

Verifiable execution-receipt ledger for the
[CXP (Cryptographic eXecution Profile)](https://cxp.dev):
RFC 6962 / RFC 9162 domain-separated SHA-256 trees, inclusion and consistency
proofs, hybrid-signed tree heads, and witness cosigning with split-view detection.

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

No third-party runtime dependencies; only same-version `@cxp-js/canonicalize`
and `@cxp-js/sign` siblings. Node.js 22+.

```bash
npm install @cxp-js/merkle
```

Append receipts to a ledger and publish a signed head — anyone can later prove a
receipt was never quietly rewritten:

```js
import { buildMerkleTree, generateInclusionProof, verifyInclusionProof } from "@cxp-js/merkle";
const proof = generateInclusionProof(buildMerkleTree(receiptHashes), 3, "gate-eu-1");
verifyInclusionProof(proof); // => true
```

## What it is for

A receipt proves what one gate decided. A ledger proves the receipts were not
quietly rewritten afterwards. Each execution receipt becomes a leaf; the gate
publishes a signed tree head (STH) over the current root, so any deletion or
editing of a past receipt changes the root and breaks the published history.

```js
import {
  buildMerkleTree,
  generateInclusionProof,
  verifyInclusionProof,
  signTreeHead,
  verifyTreeHead,
} from "@cxp-js/merkle";

const tree = buildMerkleTree(receiptHashes);
const proof = generateInclusionProof(tree, 3, "gate-eu-1");

verifyInclusionProof(proof); // => true
```

Publish the head with a machine or witness key:

```js
const sth = signTreeHead(witnessKey, { tree, ledgerId: "gate-eu-1" });
verifyTreeHead(sth, witnessPublicKey).valid; // => true
```

## Guarantees

- Leaf and internal node hashes use distinct RFC 6962 prefixes, so a tree can
  never be reinterpreted as a leaf or vice versa (second-preimage defence).
- An empty tree has the fixed RFC 9162 empty root, not a zero hash.
- Inclusion and consistency proofs are checked structurally *and* against the
  root; a truncated or reordered path fails closed.
- Witness cosigning enforces a quorum and can produce split-view evidence when
  two heads for the same ledger index disagree.
- Tree heads are signed through the same domain-separated hybrid primitives as
  the rest of CXP, so an STH signature cannot be replayed as a receipt signature.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/sign`, `@cxp-js/gate`, `@cxp-js/verify`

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
