# @cxp-js/merkle

Verifiable execution-receipt ledger for the
[CXP (Cryptographic eXecution Profile)](https://cxp.dev):
RFC 6962 / RFC 9162 domain-separated SHA-256 trees, inclusion and consistency
proofs, hybrid-signed tree heads, and witness cosigning with split-view detection.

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

- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/sign`, `@cxp-js/gate`, `@cxp-js/verify`

MIT licensed.
