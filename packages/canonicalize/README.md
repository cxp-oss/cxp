# @cxp-js/canonicalize

RFC 8785 (JSON Canonicalization Scheme) reference implementation for
[CXP (Cryptographic eXecution Profile)](https://cxp.dev) — the deterministic
serialization every CXP hash, signature, mandate binding and receipt commitment
is computed over.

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

- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Python counterpart: `cxp-py`

MIT licensed.
