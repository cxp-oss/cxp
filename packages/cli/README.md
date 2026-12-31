# `@cxp-js/cli`

**One sentence:** sign every outbound MCP tool call from your existing server — no code changes — and manage CXP keys, calls, and receipts from one `cxp` command.

Zero-config CXP CLI that runs the interactive three-act security demo, wraps
and signs outbound MCP `tools/call` frames with CXP execution mandates before
they reach the server, and provisions keys, signs calls, and verifies or
inspects payloads and receipts (`demo`, `init`, `sign`, `verify`, `inspect`).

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

## Try it in 10 seconds

```sh
npx @cxp-js/cli demo --fast
```

The demo runs a `$50` refund cap and read-only SQL policy against real handlers,
proves `handler_executed: false` on every denial, and verifies the signed
receipts offline — including rejecting a tampered receipt. Flags:

| Flag | Meaning |
|---|---|
| `--fast` | Skip the step-by-step pauses (screenshot/CI friendly). |
| `--json` | Emit NDJSON record output instead of the terminal narrative. |
| `--no-color` | Disable ANSI colour for pipes and logs. |
| `--pq compliance\|cnsa20` | Hybrid profile: `hybrid-ecdsa-p256-mldsa65` or `hybrid-ecdsa-p384-mldsa87`. |

The same demo runs from a clone with `node examples/demo/main.ts` (see
[`examples/demo`](https://github.com/cxp-oss/cxp/tree/main/examples/demo)).

## Quickstart (30 seconds)

```sh
npm install @cxp-js/cli
npx @cxp-js/cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

Use `cxp wrap` from `node_modules/.bin` after installing the package. The
wrapper spawns the server command after `--`, signs each outbound JSON-RPC
`tools/call` with `params._meta.cxp_mandate`, and passes lifecycle frames such
as `initialize` and `notifications/initialized` through untouched.

## Key and receipt tooling

The same `cxp` binary also provisions keys, signs calls, and verifies or
inspects payloads and receipts (use `./node_modules/.bin/cxp` or `npx cxp` if
you did not install it globally):

```sh
cxp --version
cxp init --pq compliance --kid agent_bot --out key.json
cxp inspect --key key.json
cxp sign --key key.json --tool issue_refund --args '{"amount_usd":120}' --ttl-seconds 60
cxp verify receipt --receipt receipt.json --principals principals.json --mode live
cxp verify ledger --sth sth.json --inclusion inclusion.json --consistency consistency.json
cxp verify webhook --payload payload.json --headers headers.json --principals principals.json
cxp inspect --receipt receipt.json
```

`cxp --version` prints the installed version (`0.5.0`). `verify` delegates
receipt, ledger, and webhook verification to `@cxp-js/verify` and exits
non-zero when verification fails.

## Options

| Flag | Meaning |
|---|---|
| `--store memory\|redis://…\|postgres://…` | Replay and velocity store; unreachable DSNs fail closed at startup. |
| `--pq compliance\|cnsa20` | Required hybrid profile: `hybrid-ecdsa-p256-mldsa65` or `hybrid-ecdsa-p384-mldsa87`. `classical` is rejected. |
| `--key env:NAME\|path` | Hybrid signing key from an environment variable or JSON file. Defaults to an ephemeral key. |
| `--ttl-seconds N` | Mandate lifetime; defaults to 60 seconds. |

## Library API

```ts
import { createFrameSigner, createWrappedStdioProcess } from "@cxp-js/cli";

const wrapped = await createWrappedStdioProcess({
  store: "memory",
  pq: "compliance",
  command: "your-mcp-server",
  args: ["--flag"],
});
console.log("wrapped pid:", wrapped.child.pid);
const exitCode = await wrapped.done;
```

The Python SDK ships the equivalent wrapper:

```sh
pip install cxp-py
cxp wrap --store memory --pq compliance -- your-mcp-server --flag
```

The Python CLI also exposes `cxp stdio`, a shadow-audit / enforce stdio proxy
(`cxp stdio --mode audit|enforce|lockdown [--principals F] [--report F] -- your-mcp-server --flag`).
That command is Python-only (`cxp-py`); the TypeScript CLI ships `cxp demo`,
`cxp wrap`, plus `init`, `sign`, `inspect`, and `verify`.

## Links

- Docs: [cxp.dev/docs](https://cxp.dev/docs)
- Wire specification: [CXP-001](https://cxp.dev/spec/cxp-001)
- Conformance vectors: [cxp.dev/conformance](https://cxp.dev/conformance)
- Companion packages: `@cxp-js/gate`, `@cxp-js/adapters`, `@cxp-js/verify`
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

MIT licensed. Zero third-party runtime dependencies.
