import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
  createWrappedStdioProcess,
  resolveWrapStore,
  type WrappedStdioProcess,
} from "./server.ts";
import { createFrameSigner, type WrapSigner, type WrapSignerOptions } from "./wrap.ts";
import {
  runDemoCommand,
  type DemoCallRecord,
  type DemoCommandOptions,
  type DemoResult,
} from "./demo.ts";
import {
  runInitCommand,
  runInspectCommand,
  runSignCommand,
  runVerifyCommand,
} from "./commands.ts";
import { denialHint, reasonFromError } from "./diagnostics.ts";

export {
  createFrameSigner,
  createWrappedStdioProcess,
  resolveWrapStore,
  runDemoCommand,
  runInitCommand,
  runInspectCommand,
  runSignCommand,
  runVerifyCommand,
  type DemoCallRecord,
  type DemoCommandOptions,
  type DemoResult,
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

function readPackageVersion(): string {
  for (const relative of ["../package.json", "../../package.json"]) {
    try {
      const parsed = JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8")) as {
        version?: unknown;
      };
      if (typeof parsed.version === "string" && parsed.version.length > 0) return parsed.version;
    } catch {
      // try the next layout (source src/ vs built dist/src/)
    }
  }
  throw new Error("Unable to read @cxp-js/cli version from package.json");
}

const VERSION = readPackageVersion();

const HELP = [
  "cxp — zero-config CXP stdio wrapper and key/receipt tooling",
  `Version: ${VERSION}`,
  "",
  "Usage:",
  "  cxp --version",
  "  cxp demo [--fast] [--json] [--no-color] [--pq compliance|cnsa20]",
  "  cxp wrap [--store memory|redis://|postgres://] [--pq compliance|cnsa20]",
  "           (--pq legal values: compliance or cnsa20; classical is rejected)",
  "           [--key env:NAME|path] [--ttl-seconds N] [-- server --flag ...]",
  "  cxp init [--pq compliance|cnsa20] [--kid NAME] [--out key.json]",
  "  cxp sign (--tool NAME [--args JSON] | --payload file) [--pq compliance|cnsa20]",
  "           [--key env:NAME|path] [--ttl-seconds N]",
  "  cxp verify receipt --receipt F [--principals F|--principals-url U]",
  "  cxp verify ledger --sth F [--inclusion F] [--leaf F] [--consistency F]",
  "  cxp verify webhook --payload F [--headers F] [--receipt F]",
  "           [--principals F|--principals-url U]",
  "  cxp inspect --key env:NAME|path | --receipt F",
  "",
  "Signs outbound JSON-RPC tools/call frames with a CXP mandate in",
  "params._meta.cxp_mandate and passes lifecycle frames through untouched.",
].join("\n");

function parseTtl(raw: string | undefined): number | undefined {
  const ttlSeconds = raw === undefined ? undefined : Number.parseInt(raw, 10);
  if (ttlSeconds !== undefined && (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0)) {
    throw new Error(`Invalid --ttl-seconds: ${raw} (expected a positive integer)`);
  }
  return ttlSeconds;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cmd = argv[0];
  if (cmd === "--version" || cmd === "-V" || cmd === "version") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(`${HELP}\n`);
    return 0;
  }
  if (cmd === "demo") {
    const { values } = parseArgs({
      args: argv.slice(1),
      options: {
        fast: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        "no-color": { type: "boolean", default: false },
        pq: { type: "string" },
      },
      allowPositionals: false,
    });
    try {
      await runDemoCommand({
        fast: values.fast === true,
        json: values.json === true,
        ...(values["no-color"] === true ? { color: false } : {}),
        pq: values.pq,
      });
    } catch (err) {
      process.stderr.write(`[cxp-wrap] ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
    return 0;
  }
  if (cmd === "init") {
    const { values } = parseArgs({
      args: argv.slice(1),
      options: {
        pq: { type: "string" },
        kid: { type: "string" },
        out: { type: "string" },
      },
      allowPositionals: false,
    });
    runInitCommand({ pq: values.pq, kid: values.kid, out: values.out });
    return 0;
  }
  if (cmd === "sign") {
    const { values } = parseArgs({
      args: argv.slice(1),
      options: {
        key: { type: "string" },
        pq: { type: "string" },
        tool: { type: "string" },
        args: { type: "string" },
        payload: { type: "string" },
        "ttl-seconds": { type: "string" },
      },
      allowPositionals: false,
    });
    runSignCommand({
      key: values.key,
      pq: values.pq,
      tool: values.tool,
      args: values.args,
      payload: values.payload,
      ttlSeconds: parseTtl(values["ttl-seconds"]),
    });
    return 0;
  }
  if (cmd === "inspect") {
    const { values } = parseArgs({
      args: argv.slice(1),
      options: {
        key: { type: "string" },
        receipt: { type: "string" },
      },
      allowPositionals: false,
    });
    runInspectCommand({ key: values.key, receipt: values.receipt });
    return 0;
  }
  if (cmd === "verify") {
    const sub = argv[1];
    if (!sub) {
      process.stderr.write("Error: provide a verify command (receipt, ledger, webhook)\n");
      return 1;
    }
    const { values } = parseArgs({
      args: argv.slice(2),
      options: {
        receipt: { type: "string" },
        payload: { type: "string" },
        headers: { type: "string" },
        sth: { type: "string" },
        "prev-sth": { type: "string" },
        inclusion: { type: "string" },
        leaf: { type: "string" },
        consistency: { type: "string" },
        principals: { type: "string" },
        "principals-url": { type: "string" },
        issuer: { type: "string" },
        mode: { type: "string" },
        now: { type: "string" },
        "allow-http-localhost": { type: "boolean", default: false },
      },
      allowPositionals: false,
    });
    return await runVerifyCommand(sub, {
      receipt: values.receipt,
      payload: values.payload,
      headers: values.headers,
      sth: values.sth,
      prevSth: values["prev-sth"],
      inclusion: values.inclusion,
      leaf: values.leaf,
      consistency: values.consistency,
      principals: values.principals,
      principalsUrl: values["principals-url"],
      issuer: values.issuer,
      mode: values.mode,
      now: values.now,
      allowHttpLocalhost: values["allow-http-localhost"] === true,
    });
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
  const ttlSeconds = parseTtl(values["ttl-seconds"]);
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
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[cxp-wrap] ${message}\n`);
      const reason = reasonFromError(message);
      const hint = denialHint(reason);
      if (reason && hint) {
        process.stderr.write(`denied: ${reason}\n  → ${hint}\n`);
      }
      process.exitCode = 1;
    });
}
