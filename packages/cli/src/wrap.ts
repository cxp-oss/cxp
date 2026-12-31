import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  algorithmStrength,
  attachMandateToPayload,
  isHybridAlgorithm,
  type DelegationGrant,
} from "../../gate/src/index.ts";
import {
  generateKeyPair,
  hasNativeMlDsa65,
  type CxpAlgorithm,
  type CxpPrivateKey,
} from "../../sign/src/index.ts";

export interface WrapSignerOptions {
  /** PQ profile: compliance (default) or cnsa20. "classical" is rejected fail-closed. */
  readonly pq?: string;
  /** Signing key reference: env:NAME, file:path, or a JSON file path. */
  readonly key?: string;
  /** Mandate TTL in seconds. */
  readonly ttlSeconds?: number;
}

export interface WrapSigner {
  /** Returns a signed JSON line, or undefined when the frame must pass through untouched. */
  signLine(line: string): string | undefined;
}

export interface LoadedKeyMaterial {
  readonly privateKey: CxpPrivateKey;
  readonly delegationChain: readonly DelegationGrant[];
}

let diagnosticLogged = false;

function logPqDiagnostic(): void {
  if (diagnosticLogged) return;
  diagnosticLogged = true;
  if (process.env.CXP_DEBUG !== "1") return;
  const backend = hasNativeMlDsa65() ? "native" : "pure-JS";
  process.stderr.write(`[cxp] ML-DSA-65 backend: ${backend}\n`);
}

export function resolveAlgorithm(pq: string | undefined): CxpAlgorithm {
  const mode = pq ?? "compliance";
  if (mode === "classical") {
    throw new Error(
      'CXP wrap pq "classical" is not permitted: CXP-001 requires hybrid post-quantum signatures for machine principals (legal values: compliance, cnsa20)'
    );
  }
  if (mode === "compliance") return "hybrid-ecdsa-p256-mldsa65";
  if (mode === "cnsa20") return "hybrid-ecdsa-p384-mldsa87";
  throw new Error(`Unknown CXP wrap pq mode: ${mode} (legal values: compliance, cnsa20)`);
}

export function readKeySource(ref: string): string {
  if (ref.startsWith("env:")) {
    const name = ref.slice(4);
    if (!name) throw new Error("CXP wrap --key env: requires a variable name");
    const value = process.env[name];
    if (value === undefined || value.trim() === "") {
      throw new Error(`CXP wrap --key environment variable ${name} is not set`);
    }
    return value;
  }
  const path = ref.startsWith("file:") ? ref.slice(5) : ref;
  if (!path) throw new Error("CXP wrap --key requires a file path or env:NAME");
  const full = resolve(path);
  if (!existsSync(full)) {
    throw new Error(`CXP wrap key file not found: ${path}`);
  }
  return readFileSync(full, "utf8");
}

function isPrivateKeyObject(value: unknown): value is CxpPrivateKey {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.kid === "string" &&
    typeof obj.alg === "string" &&
    typeof obj.v === "string" &&
    (typeof obj.ecdsaP256 === "string" ||
      typeof obj.ecdsaP384 === "string" ||
      typeof obj.ed25519 === "string" ||
      typeof obj.mlDsa65 === "string" ||
      typeof obj.mlDsa87 === "string")
  );
}

function extractDelegationChain(obj: Record<string, unknown>): readonly DelegationGrant[] {
  const raw = obj.delegationChain ?? obj.delegation_chain;
  if (raw === undefined) return [];
  const list = Array.isArray(raw) ? raw : [raw];
  for (const grant of list) {
    if (
      grant === null ||
      typeof grant !== "object" ||
      Array.isArray(grant) ||
      typeof (grant as Record<string, unknown>).body !== "object"
    ) {
      throw new Error("CXP wrap delegation chain contains an invalid grant");
    }
  }
  return list as DelegationGrant[];
}

export function parseKeyMaterial(text: string): LoadedKeyMaterial {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(
      `CXP wrap key material is not valid JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (isPrivateKeyObject(parsed)) {
    return { privateKey: parsed, delegationChain: [] };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("CXP wrap key material must be a private key JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  const candidates = [
    obj.privateKey,
    obj.private_key,
    obj.agentPrivateKey,
    obj.agent_private_key,
    obj.agent && typeof obj.agent === "object"
      ? (obj.agent as Record<string, unknown>).privateKey ??
        (obj.agent as Record<string, unknown>).private_key
      : undefined,
  ];
  const privateKey = candidates.find((candidate) => isPrivateKeyObject(candidate));
  if (!isPrivateKeyObject(privateKey)) {
    throw new Error(
      "CXP wrap key material does not contain a private key (expected privateKey, agentPrivateKey, or a key object)"
    );
  }
  return {
    privateKey,
    delegationChain: extractDelegationChain(obj),
  };
}

export function validateKeyAlgorithm(
  privateKey: CxpPrivateKey,
  required: CxpAlgorithm
): void {
  if (!isHybridAlgorithm(privateKey.alg)) {
    throw new Error(
      `CXP wrap signing key algorithm ${privateKey.alg} is not permitted: hybrid post-quantum signatures are required (${required})`
    );
  }
  if (algorithmStrength(privateKey.alg) < algorithmStrength(required)) {
    throw new Error(
      `CXP wrap signing key algorithm ${privateKey.alg} is weaker than required profile ${required}`
    );
  }
}

export async function createFrameSigner(
  options: WrapSignerOptions = {}
): Promise<WrapSigner> {
  const algorithm = resolveAlgorithm(options.pq);
  logPqDiagnostic();
  let material: LoadedKeyMaterial;
  if (options.key !== undefined) {
    const text = readKeySource(options.key);
    material = parseKeyMaterial(text);
    validateKeyAlgorithm(material.privateKey, algorithm);
  } else {
    const pair = generateKeyPair({ alg: algorithm, kid: "cxp_wrap_agent" });
    material = { privateKey: pair.privateKey, delegationChain: [] };
  }
  const { privateKey, delegationChain } = material;
  const ttlSeconds = options.ttlSeconds ?? 60;

  return {
    signLine(line: string): string | undefined {
      const trimmed = line.trim();
      if (!trimmed) return undefined;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        return undefined;
      }
      if (
        parsed === null ||
        typeof parsed !== "object" ||
        Array.isArray(parsed)
      ) {
        return undefined;
      }
      const frame = parsed as Record<string, unknown>;
      if (frame.jsonrpc !== "2.0" || frame.method !== "tools/call") {
        return undefined;
      }
      const params =
        frame.params &&
        typeof frame.params === "object" &&
        !Array.isArray(frame.params)
          ? (frame.params as Record<string, unknown>)
          : undefined;
      if (!params || typeof params.name !== "string" || !params.name) {
        return undefined;
      }
      const meta =
        params._meta && typeof params._meta === "object" && !Array.isArray(params._meta)
          ? (params._meta as Record<string, unknown>)
          : undefined;
      if (meta && meta.cxp_mandate !== undefined) {
        // Already signed by an upstream layer; preserve the existing mandate.
        return undefined;
      }
      const { signedBody } = attachMandateToPayload(privateKey, frame, {
        delegationChain,
        ttlSeconds,
      });
      return JSON.stringify(signedBody);
    },
  };
}
