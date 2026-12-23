import { parseArgs } from "node:util";
import {
  createWrappedStdioProcess,
  resolveWrapStore,
  type WrappedStdioProcess,
} from "./server.ts";
import { createFrameSigner, type WrapSigner, type WrapSignerOptions } from "./wrap.ts";

export {
  createFrameSigner,
  createWrappedStdioProcess,
  resolveWrapStore,
  type WrappedStdioProcess,
  type WrapSigner,
  type WrapSignerOptions,
};

export interface WrapCommandOptions {
  readonly store?: string;
  readonly pq?: string;
  readonly key?: string;
  readonly ttlSeconds?: number;
  readonly command: string;
  readonly args: readonly string[];
}

export async function runWrapCommand(options: WrapCommandOptions): Promise<WrappedStdioProcess> {
  if (!options.command) {
    throw new Error("Provide the wrapped MCP server command after `--`");
  }
  return createWrappedStdioProcess({
    store: options.store,
    pq: options.pq,
    key: options.key,
    ttlSeconds: options.ttlSeconds,
    command: options.command,
    args: options.args,
  });
}

const HELP = [
  "cxp-proxy — zero-config CXP stdio wrapper for MCP servers",
  "",
  "Usage:",
  "  cxp-proxy wrap [--store memory|redis://|postgres://] [--pq compliance|cnsa20]",
  "                 [--key env:NAME|path] [-- server --flag ...]",
  "",
  "Signs outbound JSON-RPC tools/call frames with a CXP mandate in",
  "params._meta.cxp_mandate and passes lifecycle frames through untouched.",
].join("\n");

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(`${HELP}\n`);
    return 0;
  }
  if (cmd !== "wrap") {
    process.stderr.write(`[cxp-wrap] unknown command: ${cmd}\n`);
    return 1;
  }
  const rest = argv.slice(1);
  const sepIdx = rest.indexOf("--");
  const flagArgs = sepIdx >= 0 ? rest.slice(0, sepIdx) : rest;
  const childArgs = sepIdx >= 0 ? rest.slice(sepIdx + 1) : [];
  const { values } = parseArgs({
    args: [...flagArgs],
    options: {
      store: { type: "string" },
      pq: { type: "string" },
      key: { type: "string" },
      "ttl-seconds": { type: "string" },
    },
    allowPositionals: false,
  });
  const command = childArgs[0];
  if (!command) {
    process.stderr.write("Error: provide the wrapped MCP server command after `--`\n");
    return 1;
  }
  const ttlRaw = values["ttl-seconds"];
  const ttlSeconds =
    ttlRaw === undefined ? undefined : Number.parseInt(ttlRaw, 10);
  if (ttlSeconds !== undefined && (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0)) {
    throw new Error(`Invalid --ttl-seconds: ${ttlRaw} (expected a positive integer)`);
  }
  const wrapped = await runWrapCommand({
    store: values.store,
    pq: values.pq,
    key: values.key,
    ttlSeconds,
    command,
    args: childArgs.slice(1),
  });
  return wrapped.done;
}

const invokedPath = process.argv[1] ? decodeURIComponent(new URL(`file://${process.argv[1]}`).pathname) : "";
if (import.meta.url === `file://${invokedPath}`) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(
        `[cxp-wrap] ${err instanceof Error ? err.message : String(err)}\n`
      );
      process.exitCode = 1;
    });
}
