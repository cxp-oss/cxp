import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { canonicalizeJson } from "../../canonicalize/src/index.ts";
import { attachMandateToPayload, isHybridAlgorithm } from "../../gate/src/index.ts";
import {
  generateKeyPair,
  type CxpAlgorithm,
  type CxpPrivateKey,
} from "../../sign/src/index.ts";
import {
  verifyExecutionReceiptWithDiscovery,
  verifyLedgerWithDiscovery,
  verifyWebhookWithDiscovery,
  type DiscoveryDocument,
} from "../../verify/src/index.ts";
import type { ExecutionReceipt } from "../../gate/src/index.ts";
import type {
  MerkleConsistencyProof,
  MerkleInclusionProof,
  SignedTreeHead,
} from "../../merkle/src/index.ts";
import type { CxpDetachedReceipt } from "../../sign/src/index.ts";
import {
  parseKeyMaterial,
  readKeySource,
  resolveAlgorithm,
  validateKeyAlgorithm,
} from "./wrap.ts";
import { denialHint } from "./diagnostics.ts";

function writeDenialHint(reason: unknown): void {
  if (typeof reason !== "string") return;
  const hint = denialHint(reason);
  if (hint) {
    process.stderr.write(`denied: ${reason}\n  → ${hint}\n`);
  }
}

function writeVerifyHint(result: { valid?: boolean; reason?: unknown; error?: unknown }): void {
  if (result.valid) return;
  writeDenialHint(result.reason ?? result.error);
}

export interface InitCommandOptions {
  readonly pq?: string;
  readonly kid?: string;
  readonly out?: string;
}

/** Generates a hybrid key pair and writes `{ privateKey, publicKey, delegationChain }`. */
export function runInitCommand(options: InitCommandOptions = {}): void {
  const algorithm = resolveAlgorithm(options.pq);
  const kid = options.kid ?? "cxp_agent";
  const pair = generateKeyPair({ alg: algorithm, kid });
  const bundle = {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    delegationChain: [],
  };
  const json = JSON.stringify(bundle, null, 2);
  if (options.out) {
    const target = resolve(options.out);
    writeFileSync(target, `${json}\n`, { encoding: "utf8", mode: 0o600 });
    chmodSync(target, 0o600);
    process.stdout.write(
      `${JSON.stringify({ kid: pair.publicKey.kid, alg: pair.publicKey.alg, out: target })}\n`
    );
    return;
  }
  process.stdout.write(`${json}\n`);
}

export interface SignCommandOptions {
  readonly key?: string;
  readonly pq?: string;
  readonly ttlSeconds?: number;
  readonly tool?: string;
  readonly args?: string;
  readonly payload?: string;
}

function parseJsonStrict(text: string, label: string): unknown {
  try {
    canonicalizeJson(text);
    return JSON.parse(text);
  } catch (err) {
    throw new Error(
      `Invalid ${label} JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

/** Signs an MCP `tools/call` payload (or a supplied payload file) with a CXP mandate. */
export function runSignCommand(options: SignCommandOptions): void {
  const algorithm = resolveAlgorithm(options.pq);
  let privateKey: CxpPrivateKey;
  let delegationChain: readonly import("../../gate/src/index.ts").DelegationGrant[] = [];
  if (options.key !== undefined) {
    const material = parseKeyMaterial(readKeySource(options.key));
    validateKeyAlgorithm(material.privateKey, algorithm);
    privateKey = material.privateKey;
    delegationChain = material.delegationChain;
  } else {
    const pair = generateKeyPair({ alg: algorithm, kid: "cxp_sign_agent" });
    privateKey = pair.privateKey;
  }

  let payload: unknown;
  if (options.payload !== undefined) {
    const full = resolve(options.payload);
    if (!existsSync(full)) {
      throw new Error(`Payload file not found: ${options.payload}`);
    }
    payload = parseJsonStrict(readFileSync(full, "utf8"), "payload");
  } else {
    if (!options.tool) {
      throw new Error("Provide --payload <file> or --tool <name>");
    }
    const parsedArgs =
      options.args === undefined ? {} : parseJsonStrict(options.args, "--args");
    if (
      parsedArgs === null ||
      typeof parsedArgs !== "object" ||
      Array.isArray(parsedArgs)
    ) {
      throw new Error("--args JSON must be an object");
    }
    const args = parsedArgs as Record<string, unknown>;
    payload = {
      jsonrpc: "2.0",
      id: "cxp_sign_1",
      method: "tools/call",
      params: { name: options.tool, arguments: args },
    };
  }

  const ttlSeconds = options.ttlSeconds ?? 60;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error(`Invalid --ttl-seconds: ${String(options.ttlSeconds)} (expected a positive integer)`);
  }
  const { signedBody } = attachMandateToPayload(privateKey, payload, {
    delegationChain,
    ttlSeconds,
  });
  process.stdout.write(`${JSON.stringify(signedBody)}\n`);
}

export interface InspectCommandOptions {
  readonly key?: string;
  readonly receipt?: string;
}

function classifyPrincipal(alg: CxpAlgorithm): string {
  if (isHybridAlgorithm(alg)) {
    return alg.includes("p384") ? "witness" : "machine";
  }
  return alg === "ecdsa-p256" ? "human" : "unknown";
}

/** Prints a summary of a key file or an execution receipt. */
export function runInspectCommand(options: InspectCommandOptions): void {
  if (options.key !== undefined) {
    let rawKey: string;
    try {
      rawKey = readKeySource(options.key);
    } catch (err) {
      throw new Error(
        `Inspect could not read key source: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    const material = parseKeyMaterial(rawKey);
    const pub = material.privateKey;
    process.stdout.write(
      `${JSON.stringify(
        {
          kind: "key",
          kid: pub.kid,
          alg: pub.alg,
          hybrid: isHybridAlgorithm(pub.alg),
          principalClass: classifyPrincipal(pub.alg),
          hasDelegationChain: material.delegationChain.length > 0,
        },
        null,
        2
      )}\n`
    );
    return;
  }
  if (options.receipt !== undefined) {
    const full = resolve(options.receipt);
    if (!existsSync(full)) {
      throw new Error(`Inspect could not read receipt file: ${options.receipt} (check the path)`);
    }
    const receipt = parseJsonStrict(
      readFileSync(full, "utf8"),
      "receipt"
    ) as ExecutionReceipt;
    const body = receipt?.body;
    if (!body || typeof body !== "object") {
      throw new Error("Inspect expected a CXP execution receipt JSON object with a \"body\" field; this file has a different shape");
    }
    process.stdout.write(
      `${JSON.stringify(
        {
          kind: "receipt",
          receipt_id: body.receipt_id,
          decision: body.decision,
          reason: body.reason,
          tool: body.tool,
          env: body.env,
          executor_kid: body.executor_kid,
          executor_type: body.executor_type,
          approver_kids: body.approver_kids,
          mutation_sha256: body.mutation_sha256,
          mandate_sha256: body.mandate_sha256,
          gate_kid: body.gate_kid,
          ts: body.ts,
        },
        null,
        2
      )}\n`
    );
    if (body.decision === "DENY") {
      writeDenialHint(body.reason);
    }
    return;
  }
  throw new Error("Provide --key <file|env:NAME> or --receipt <file>");
}

export interface VerifyCommandOptions {
  readonly receipt?: string;
  readonly payload?: string;
  readonly headers?: string;
  readonly sth?: string;
  readonly prevSth?: string;
  readonly inclusion?: string;
  readonly leaf?: string;
  readonly consistency?: string;
  readonly principals?: string;
  readonly principalsUrl?: string;
  readonly issuer?: string;
  readonly mode?: string;
  readonly now?: string;
  readonly allowHttpLocalhost?: boolean;
}

function loadJsonFile<T>(filePath: string): T {
  const full = resolve(filePath);
  if (!existsSync(full)) {
    throw new Error(`File not found: ${filePath}`);
  }
  const text = readFileSync(full, "utf8");
  canonicalizeJson(text);
  return JSON.parse(text) as T;
}

/**
 * Thin delegator to `@cxp-js/verify` — the single canonical verifier. Never
 * reimplements crypto here; returns the verifier's `valid` flag as exit code.
 */
export async function runVerifyCommand(
  command: string,
  options: VerifyCommandOptions
): Promise<number> {
  const mode = options.mode;
  if (mode !== undefined && mode !== "live" && mode !== "archival") {
    throw new Error(`Invalid --mode: ${mode} (expected live or archival)`);
  }
  const discoveryDocument = options.principals
    ? loadJsonFile<DiscoveryDocument>(options.principals)
    : undefined;
  const common = {
    ...(discoveryDocument !== undefined ? { discoveryDocument } : {}),
    ...(options.principalsUrl !== undefined
      ? { discoveryUrl: options.principalsUrl }
      : {}),
    ...(options.issuer !== undefined ? { expectedIssuer: options.issuer } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    allowHttpLocalhost: options.allowHttpLocalhost === true,
  };

  if (command === "receipt") {
    if (!options.receipt) throw new Error("--receipt <file> is required");
    const result = await verifyExecutionReceiptWithDiscovery({
      receipt: loadJsonFile<ExecutionReceipt>(options.receipt),
      ...common,
      mode: (mode as "live" | "archival" | undefined) ?? "archival",
    });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    writeVerifyHint(result);
    return result.valid ? 0 : 1;
  }
  if (command === "webhook") {
    if (!options.payload) throw new Error("--payload <file> is required");
    const result = await verifyWebhookWithDiscovery({
      payload: loadJsonFile<unknown>(options.payload),
      ...(options.headers
        ? { headers: loadJsonFile<Record<string, string>>(options.headers) }
        : {}),
      ...(options.receipt
        ? { receipt: loadJsonFile<CxpDetachedReceipt>(options.receipt) }
        : {}),
      ...common,
      mode: (mode as "live" | "archival" | undefined) ?? "live",
    });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    writeVerifyHint(result);
    return result.valid ? 0 : 1;
  }
  if (command === "ledger") {
    if (!options.sth) throw new Error("--sth <file> is required");
    const result = await verifyLedgerWithDiscovery({
      sth: loadJsonFile<SignedTreeHead>(options.sth),
      ...(options.prevSth
        ? { previousSth: loadJsonFile<SignedTreeHead>(options.prevSth) }
        : {}),
      ...(options.inclusion
        ? { inclusionProof: loadJsonFile<MerkleInclusionProof>(options.inclusion) }
        : {}),
      ...(options.leaf ? { leafEntry: loadJsonFile<unknown>(options.leaf) } : {}),
      ...(options.consistency
        ? { consistencyProof: loadJsonFile<MerkleConsistencyProof>(options.consistency) }
        : {}),
      ...common,
      mode: (mode as "live" | "archival" | undefined) ?? "live",
    });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    writeVerifyHint(result);
    return result.valid ? 0 : 1;
  }
  throw new Error(`Unknown verify command: ${command} (expected receipt, ledger, or webhook)`);
}
