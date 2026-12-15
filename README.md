# CXP — Give your AI agent a leash, not a password

[![npm](https://img.shields.io/npm/v/@cxp-js/gate?label=%40cxp-js%2Fgate)](https://www.npmjs.com/package/@cxp-js/gate)
[![PyPI](https://img.shields.io/pypi/v/cxp-py)](https://pypi.org/project/cxp-py/)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![release](https://github.com/cxp-oss/cxp/actions/workflows/publish.yml/badge.svg)](https://github.com/cxp-oss/cxp/actions/workflows/publish.yml)

**CXP (Cryptographic eXecution Profile)** is an MIT, zero-custody authorization
profile and execution-receipt layer with reference SDKs that check every
AI-agent tool call against a signed, single-use permission before it runs. It
adds no new token format: CXP profiles OAuth RAR and SD-JWT, and adds the trust
state and tamper-evident receipts around them.

A prompt-injected agent can ask for anything. It cannot forge a permission it was
never granted. CXP enforces that outside the model: over MCP `tools/call`, plain
JSON HTTP, and CI/CD mutations.

This repository contains the two reference implementations and the wire
specifications, and nothing else:

- `@cxp-js/*` — five TypeScript/ESM packages for Node 22+ with no third-party runtime dependencies (same-version `@cxp-js/*` siblings only).
- `cxp-py` — the same gate semantics in Python (import package `cxp_gate`).
- `specs/` — CXP-001, vendor-neutral and model-provider-neutral.

The documentation site and playground live at <https://cxp.dev> and are not part
of this repository.

## Start here

- **Source repository**: [github.com/cxp-oss/cxp](https://github.com/cxp-oss/cxp)
- **npm packages (canonical install)**: [`@cxp-js/*` 0.2.5](https://www.npmjs.com/package/@cxp-js/gate)
- **GitHub Packages mirrors (optional)**: [`@cxp-oss/*` 0.2.5](https://github.com/orgs/cxp-oss/packages?repo_name=cxp) (same code, republished to GitHub Packages; requires auth)
- **PyPI package**: [`cxp-py` 0.2.5](https://pypi.org/project/cxp-py/)
- **Linked artifacts**: [cxp-oss/artifacts](https://github.com/orgs/cxp-oss/artifacts) (organization-wide provenance and storage records)
- **Docs and quickstart**: <https://cxp.dev/docs>
- **Specification**: [CXP-001](https://cxp.dev/specs/cxp-001) (execution mandates,
  argument constraints, algorithm matrix, principal discovery, circuit breakers,
  receipts, and the reason registry)
- **Watch a hijacked agent get stopped**: <https://cxp.dev>

## Quickstart

**Prerequisite:** Node.js 22 or newer (`node --version`). There is no service,
database, or native build step to start.

1. **Create a project and install the canonical npm packages.**

   ```bash
   mkdir cxp-quickstart && cd cxp-quickstart
   npm init -y
   npm install @cxp-js/gate @cxp-js/sign
   ```

   Install `@cxp-js/*` from npm — that is the canonical distribution. The
   `@cxp-oss/*` packages on GitHub Packages are optional mirrors and require
   registry authentication, so do not use them for this quickstart.

2. **Save this as `quickstart.mjs`.**

   ```js
   import { generateKeyPair } from "@cxp-js/sign";
   import {
     attenuateDelegation,
     createDelegationGrant,
     createExecutionMandate,
     evaluateGate,
     publicKeyToPrincipalEntry,
     verifyExecutionReceipt,
     InMemoryNonceStore,
     InMemoryVelocityTracker,
   } from "@cxp-js/gate";

   // Keys: human approval is ecdsa-p256; machine principals are hybrid.
   const human = generateKeyPair({ kid: "human:alice" });
   const agent = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "agent:support" });
   const gate = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "gate:prod" });

   // Alice gives the agent permission to run one tool in staging only.
   const grant = createDelegationGrant(human.privateKey, {
     subjectKid: agent.publicKey.kid,
     scope: {
       allowed_tools: ["db.execute_query"],
       allowed_envs: ["staging"],
       max_amount_usd: 0,
       max_window_spend_usd: 0,
       max_calls_per_window: 10,
       window_seconds: 60,
       require_human_quorum: false,
     },
   });

   // The agent asks to run a query in production.
   const dangerousCall = {
     jsonrpc: "2.0",
     id: "call_01",
     method: "tools/call",
     params: {
       name: "db.execute_query",
       arguments: { sql: "DROP TABLE customers", env: "production" },
     },
   };

   const mandate = createExecutionMandate(agent.privateKey, dangerousCall, {
     delegationChain: [grant],
   });

   const result = evaluateGate({
     payload: dangerousCall,
     mandate,
     directory: {
       v: "1.0",
       issuer: "https://acme.example",
       updated_at: new Date().toISOString(),
       keys: [
         publicKeyToPrincipalEntry(human.publicKey, "human"),
         publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
         publicKeyToPrincipalEntry(gate.publicKey, "witness"),
       ],
     },
     gatePrivateKey: gate.privateKey,
     nonceStore: new InMemoryNonceStore(),
     velocityTracker: new InMemoryVelocityTracker(),
   });

   console.log("decision:", result.decision, result.reason);
   console.log("receipt valid:", verifyExecutionReceipt(result.receipt, gate.publicKey).valid);

   // A child grant cannot widen the parent's scope.
   try {
     attenuateDelegation(agent.privateKey, [grant], {
       subjectKid: "agent:sub",
       scope: {
         allowed_tools: ["db.execute_query"],
         allowed_envs: ["production"],
         max_amount_usd: 0,
         max_window_spend_usd: 0,
         max_calls_per_window: 10,
         window_seconds: 60,
         require_human_quorum: false,
       },
     });
   } catch (err) {
     console.log("delegation:", err.message);
   }
   ```

3. **Run it.**

   ```bash
   node quickstart.mjs
   ```

   Expected output:

   ```
   decision: DENY env_not_allowed
   receipt valid: true
   delegation: delegation_widening_violation: env 'production' not permitted by parent grant
   ```

   Change `env: "production"` to `env: "staging"` and re-run: the same call
   becomes `decision: ALLOW authorized_delegation`, while the child grant still
   fails to widen.

What just happened:

- The human signed a narrow delegation grant; the agent signed a single-use
  mandate bound to the exact payload by `mutation_sha256`.
- The gate checked the signed mandate and scope outside the model and refused the
  production call with `env_not_allowed`.
- `verifyExecutionReceipt` checked the receipt offline with only the gate's public
  key — no server, database, or network.
- Widening a child grant failed at creation, because `child_scope ⊆ parent_scope`
  is enforced at every hop.

The Python package `cxp-py` (`pip install cxp-py`) implements the same gate
semantics; full Python examples are at <https://cxp.dev/docs>.

## Packages

The `@cxp-js/*` packages declare no third-party runtime dependencies (only
same-version `@cxp-js/*` siblings). The Python package declares
`cryptography>=51.0.1` only, for its native primitives. Everything else builds
on `node:crypto`, the Web Crypto API, and native ESM.

| Package | Registry | What it does |
|---|---|---|
| `@cxp-js/canonicalize` | [npm](https://www.npmjs.com/package/@cxp-js/canonicalize) | RFC 8785 JSON Canonicalization Scheme, deterministic across runtimes |
| `@cxp-js/sign` | [npm](https://www.npmjs.com/package/@cxp-js/sign) | ECDSA P-256, Ed25519, and hybrid ML-DSA-65/87 signing plus the compact header envelope |
| `@cxp-js/gate` | [npm](https://www.npmjs.com/package/@cxp-js/gate) | Mandates, strictly monotonic delegation, spend/velocity limits, circuit breakers, receipts |
| `@cxp-js/verify` | [npm](https://www.npmjs.com/package/@cxp-js/verify) | Offline receipt verification and discovery-aware key-epoch checks |
| `@cxp-js/merkle` | [npm](https://www.npmjs.com/package/@cxp-js/merkle) | Append-only receipt ledgers, inclusion and consistency proofs, signed tree heads |
| `cxp-py` | [PyPI](https://pypi.org/project/cxp-py/) | The same gate semantics with snake_case exports |

**Canonical install:** use [`@cxp-js/*`](https://www.npmjs.com/package/@cxp-js/gate)
from npm. GitHub Packages does not allow an npm scope that differs from the
organization owner, so optional mirrors of the five npm packages are also
published there under
[`@cxp-oss/*`](https://github.com/orgs/cxp-oss/packages?repo_name=cxp)
(`@cxp-oss/canonicalize`, `@cxp-oss/sign`, `@cxp-oss/merkle`, `@cxp-oss/gate`,
`@cxp-oss/verify`). They are self-contained mirrors of the `@cxp-js/*` packages:
internal imports and sibling dependencies point at `@cxp-oss/*`. GitHub Packages
requires authentication even for public packages; configure npm with a GitHub
token scoped to `read:packages` and `@cxp-oss:registry=https://npm.pkg.github.com`
before installing them. The mirrors are not the recommended install path; the
canonical packages remain [`@cxp-js/*`](https://www.npmjs.com/package/@cxp-js/gate)
on npm.

Each package has its own README with a worked example. Release `v0.2.5` is
published to npm (`@cxp-js/*` 0.2.5) with Sigstore provenance, mirrored to GitHub
Packages (`@cxp-oss/*` 0.2.5), and published to PyPI (`cxp-py` 0.2.5) via trusted
publishing with PEP 740 attestations. All seven artifacts are linked in the
[organization's linked artifacts](https://github.com/orgs/cxp-oss/artifacts).
`./scripts/pack.sh` builds the identical artifacts locally into `dist/npm/`
and `dist/pypi/`.

## Security model in one paragraph

Every hash and signature covers RFC 8785 canonical bytes. Algorithms are keyed on
the principal class rather than globally: machine principals (`ai-agent`,
`ci-runner`, `external-saas`) and witnesses **require** hybrid ECDSA P-256
**and** ML-DSA-65 with both verifying (strict AND); a `human` approver uses
hardware-bound `ecdsa-p256` only, because no WebAuthn authenticator or PIV token
can produce ML-DSA. Any chain containing a hybrid hop must be hybrid at every
hop — downgrade is forbidden. Delegation is strictly monotonic: a child scope must
satisfy `child_scope ⊆ parent_scope` at every hop. Mandates are single-use,
TTL-bounded, and bound to one payload hash, with cumulative spend and call-velocity
checks across a rolling window. Receipts are self-contained and verifiable
offline, and can be sealed into a Merkle log for tamper evidence.

## Development

Node.js 22 or newer (`node --version`). The packages are TypeScript sources run
directly by Node's type stripping; there is no compile step for development.

```bash
# Runtime dependencies must stay empty apart from same-version @cxp-js/* siblings
node -e 'const fs=require("fs"); for (const p of ["canonicalize","sign","merkle","gate","verify"]) { const d=JSON.parse(fs.readFileSync(`packages/${p}/package.json`)).dependencies; const bad=Object.keys(d).filter(n=>!n.startsWith("@cxp-js/")); console.log(p, bad.length ? bad : "ok"); }'

# Test suite
node --test packages/*/test/*.test.ts

# Python: ML-DSA requires cryptography >= 43 (declared: >=51.0.1).
# Run from a venv so the dependency resolves correctly; older interpreters skip cleanly.
python3 -m venv .venv
.venv/bin/pip install 'cryptography>=51.0.1'
.venv/bin/python -m unittest discover -s packages/python/tests -v
```

### Packaging and releases

```bash
./scripts/pack.sh            # compile + pack into dist/ (never contacts a registry)
./scripts/publish-check.sh   # install the artifacts into a clean consumer and verify them
```

`scripts/publish-check.sh` is the release gate: it installs every tarball and the
wheel into a throwaway project, asserts no third-party runtime dependency is
present, and exercises canonicalization, hybrid signing, a gate allow/deny pair,
receipt verification, replay rejection and both CLIs.

Publishing runs from `.github/workflows/publish.yml` when a new `v*` tag is
pushed, with npm provenance, PyPI trusted publishing with PEP 740 attestations,
and `@cxp-oss/*` mirrors published to GitHub Packages with `GITHUB_TOKEN`.
It never publishes from a workstation, and the workflow refuses a tag whose
version does not match all five `package.json` files, their `@cxp-js/*`
dependency pins, and `pyproject.toml`. The workflow can also be dispatched
manually to backfill linked-artifact metadata or GitHub Packages mirrors for an
already-published version. Never move or force-push a published tag;
supersede a release with a new version and tag.

## License

MIT. See [LICENSE](LICENSE).
