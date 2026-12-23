# `@cxp-js/cli`

Zero-config CXP stdio wrapper that signs outbound MCP `tools/call` frames with
CXP execution mandates before they reach the server.

```sh
npx @cxp-js/cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

Use `cxp-proxy wrap` from `node_modules/.bin` after installing the package. The
wrapper spawns the server command after `--`, signs each outbound JSON-RPC
`tools/call` with `params._meta.cxp_mandate`, and passes lifecycle frames such
as `initialize` and `notifications/initialized` through untouched.

## Options

| Flag | Meaning |
|---|---|
| `--store memory\|redis://…\|postgres://…` | Replay and velocity store; unreachable DSNs fail closed at startup. |
| `--pq compliance\|cnsa20` | Required hybrid profile: `hybrid-ecdsa-p256-mldsa65` or `hybrid-ecdsa-p384-mldsa87`. `classical` is rejected. |
| `--key env:NAME\|path` | Hybrid signing key from an environment variable or JSON file. Defaults to an ephemeral key. |
| `--ttl-seconds N` | Mandate lifetime; defaults to 120 seconds. |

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
python -m cxp_gate.cli wrap --store memory --pq compliance -- your-mcp-server --flag
```

MIT licensed. Zero third-party runtime dependencies.
