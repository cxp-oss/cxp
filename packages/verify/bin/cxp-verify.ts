#!/usr/bin/env node
/**
 * cxp-verify — CXP/1.0 standalone CLI verifier with no third-party runtime dependencies.
 *
 * Usage:
 *   npx --package @cxp-js/verify cxp-verify receipt \
 *     --receipt execution-receipt.json \
 *     [--principals cxp-principals.json | --principals-url https://cxp.dev/.well-known/cxp-principals.json]
 *
 *   npx --package @cxp-js/verify cxp-verify ledger \
 *     --sth sth.json [--inclusion inc.json] [--leaf leaf.json] [--consistency cons.json] \
 *     [--principals cxp-principals.json | --principals-url https://cxp.dev/.well-known/cxp-principals.json]
 *
 * Exits 0 on valid cryptographic verification, 1 on failure.
 */

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { canonicalizeJson } from "../../canonicalize/src/index.ts";
import type { ExecutionReceipt } from "../../gate/src/index.ts";
import type {
  MerkleConsistencyProof,
  MerkleInclusionProof,
  SignedTreeHead,
} from "../../merkle/src/index.ts";
import type { CxpDetachedReceipt } from "../../sign/src/index.ts";
import {
  verifyExecutionReceiptWithDiscovery,
  verifyLedgerWithDiscovery,
  verifyWebhookWithDiscovery,
  type DiscoveryDocument,
} from "../src/index.ts";

function loadJsonFile<T>(filePath: string): T {
  const text = readFileSync(filePath, "utf8");
  canonicalizeJson(text);
  return JSON.parse(text) as T;
}

function readPackageVersion(): string {
  for (const relative of ["../package.json", "../../package.json"]) {
    try {
      const parsed = JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8")) as {
        version?: unknown;
      };
      if (typeof parsed.version === "string" && parsed.version.length > 0) return parsed.version;
    } catch {
      // try the next layout (source bin/ vs built dist/bin/)
    }
  }
  throw new Error("Unable to read @cxp-js/verify version from package.json");
}

const VERSION = readPackageVersion();

async function main(): Promise<void> {
  const command = process.argv[2];
  if (command === "--version" || command === "-V") {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }
  if (!command || command === "--help" || command === "-h") {
    console.log(
      [
        "cxp-verify (CXP/1.0 Zero-Dependency CLI Verifier)",
        `Version: ${VERSION}`,
        "",
        "Commands:",
        "  receipt  Verify a CXP-001 Gate Execution Receipt offline against /.well-known/cxp-principals.json",
        "  ledger   Verify CXP-001 Signed Tree Head + Merkle inclusion/consistency proofs",
        "  webhook  Verify legacy CXP inline/detached signed payload against discovery keys",
      ].join("\n")
    );
    process.exit(0);
  }

  const { values } = parseArgs({
    args: process.argv.slice(3),
    options: {
      payload: { type: "string" },
      headers: { type: "string" },
      receipt: { type: "string" },
      sth: { type: "string" },
      "prev-sth": { type: "string" },
      inclusion: { type: "string" },
      leaf: { type: "string" },
      consistency: { type: "string" },
      keys: { type: "string" },
      "keys-url": { type: "string" },
      principals: { type: "string" },
      "principals-url": { type: "string" },
      issuer: { type: "string" },
      mode: { type: "string" },
      now: { type: "string" },
      "allow-http-localhost": { type: "boolean", default: false },
    },
  });

  const keysFile = values.principals ?? values.keys;
  const discoveryDocument = keysFile
    ? loadJsonFile<DiscoveryDocument>(keysFile)
    : undefined;
  const discoveryUrl = values["principals-url"] ?? values["keys-url"];
  let explicitMode: "live" | "archival" | undefined;
  if (values.mode !== undefined) {
    if (values.mode !== "live" && values.mode !== "archival") {
      console.error(
        JSON.stringify({
          valid: false,
          error: `Invalid --mode: ${values.mode} (expected live or archival)`,
        })
      );
      process.exit(1);
    }
    explicitMode = values.mode;
  }
  const mode = explicitMode ?? "live";

  if (command === "receipt") {
    if (!values.receipt) {
      console.error(JSON.stringify({ valid: false, error: "--receipt <file> is required" }));
      process.exit(1);
    }
    const result = await verifyExecutionReceiptWithDiscovery({
      receipt: loadJsonFile<ExecutionReceipt>(values.receipt),
      ...(discoveryDocument !== undefined ? { discoveryDocument } : {}),
      ...(discoveryUrl !== undefined ? { discoveryUrl } : {}),
      ...(values.issuer !== undefined ? { expectedIssuer: values.issuer } : {}),
      ...(values.now !== undefined ? { now: values.now } : {}),
      allowHttpLocalhost: values["allow-http-localhost"] === true,
      mode: explicitMode ?? "archival",
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (command === "webhook") {
    if (!values.payload) {
      console.error(JSON.stringify({ valid: false, error: "--payload <file> is required" }));
      process.exit(1);
    }
    const result = await verifyWebhookWithDiscovery({
      payload: loadJsonFile<unknown>(values.payload),
      ...(values.headers
        ? { headers: loadJsonFile<Record<string, string>>(values.headers) }
        : {}),
      ...(values.receipt
        ? { receipt: loadJsonFile<CxpDetachedReceipt>(values.receipt) }
        : {}),
      ...(discoveryDocument !== undefined ? { discoveryDocument } : {}),
      ...(discoveryUrl !== undefined ? { discoveryUrl } : {}),
      ...(values.issuer !== undefined ? { expectedIssuer: values.issuer } : {}),
      ...(values.now !== undefined ? { now: values.now } : {}),
      allowHttpLocalhost: values["allow-http-localhost"] === true,
      mode,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (command === "ledger") {
    if (!values.sth) {
      console.error(JSON.stringify({ valid: false, error: "--sth <file> is required" }));
      process.exit(1);
    }
    const result = await verifyLedgerWithDiscovery({
      sth: loadJsonFile<SignedTreeHead>(values.sth),
      ...(values["prev-sth"]
        ? { previousSth: loadJsonFile<SignedTreeHead>(values["prev-sth"]) }
        : {}),
      ...(values.inclusion
        ? { inclusionProof: loadJsonFile<MerkleInclusionProof>(values.inclusion) }
        : {}),
      ...(values.leaf ? { leafEntry: loadJsonFile<unknown>(values.leaf) } : {}),
      ...(values.consistency
        ? { consistencyProof: loadJsonFile<MerkleConsistencyProof>(values.consistency) }
        : {}),
      ...(discoveryDocument !== undefined ? { discoveryDocument } : {}),
      ...(discoveryUrl !== undefined ? { discoveryUrl } : {}),
      ...(values.issuer !== undefined ? { expectedIssuer: values.issuer } : {}),
      ...(values.now !== undefined ? { now: values.now } : {}),
      allowHttpLocalhost: values["allow-http-localhost"] === true,
      mode,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  console.error(JSON.stringify({ valid: false, error: `Unknown command: ${command}` }));
  process.exit(1);
}

main().catch((err) => {
  console.error(
    JSON.stringify({ valid: false, error: err instanceof Error ? err.message : String(err) })
  );
  process.exit(1);
});
