/**
 * Ergonomic one-call guard facade for MCP tool registries.
 *
 * This is a thin resolver over the existing adapter gate: it resolves a store
 * DSN fail-closed, maps `pqMode` to the required hybrid algorithm, translates
 * per-tool budgets/SQL/role policy into server-bound Tool Policy Contracts,
 * and delegates evaluation to `createAdapterGate` so receipts stay byte-identical.
 */
import {
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  publicKeyToPrincipalEntry,
  type ArgumentPredicate,
  type CapabilityScope,
  type CxpPrivateKey,
  type ExecutionMandate,
  type ExecutionReceipt,
  type GateEvaluationResult,
  type GateNonceStore,
  type GateVelocityTracker,
  type ToolPolicyContract,
} from "../../gate/src/index.ts";
import { buildMerkleTree, signTreeHead, type MerkleTree, type SignedTreeHead } from "../../merkle/src/index.ts";
import { hasNativeMlDsa65, hasNativeMlDsa87 } from "../../sign/src/index.ts";
import { createPostgresStores, createRedisStores } from "../../gate-store/src/index.ts";
import {
  buildMcpToolCallPayload,
  createAdapterGate,
  formatDenial,
  generateKeyPair,
  isDenied,
  unknownToolBody,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";
import { attenuateSubAgentHandoff } from "./handoff.ts";
import {
  createMcpGateMiddleware,
  protectMcpServer as protectMcpServerLegacy,
  type McpGateMiddleware,
  type McpToolHandlers,
  type McpToolResultLike,
} from "./mcp.ts";

export type StoreDsn =
  | "memory"
  | `redis://${string}`
  | `postgres://${string}`
  | `postgresql://${string}`;

export type PqMode = "compliance" | "cnsa20" | "classical";

export interface GuardToolPolicy {
  readonly maxAmountUsd?: number;
  readonly allowSql?: "read" | "write" | "ddl";
  readonly roles?: readonly string[];
}

export interface GuardOptions {
  readonly store?: StoreDsn;
  readonly pqMode?: PqMode;
  readonly budgetUsd?: number;
  readonly windowSeconds?: number;
  readonly requireMandate?: boolean;
  readonly requireNativePq?: boolean;
  readonly tools?: Readonly<Record<string, GuardToolPolicy>>;
}

export interface GuardToolResult extends McpToolResultLike {
  readonly decision?: GateEvaluationResult["decision"];
  readonly reason?: string;
  readonly receipt_sha256?: string | undefined;
  readonly receipt?: ExecutionReceipt | undefined;
}

export interface GuardMerkleBatch {
  readonly ledgerId: string;
  readonly tree: MerkleTree;
  readonly sth: SignedTreeHead;
  readonly receiptCount: number;
  readonly receipts: readonly ExecutionReceipt[];
}

export interface GuardAttenuationOptions {
  readonly grantId?: string;
  readonly notBefore?: string;
  readonly expiresAt?: string;
}

export interface GuardProtectedMcpServer {
  readonly gate: AdapterGateContext;
  readonly middleware: McpGateMiddleware;
  readonly mlDsa65Backend: string;
  callTool(
    name: string,
    args: Record<string, unknown>,
    options?: { mandate?: ExecutionMandate; rpcId?: string | number }
  ): Promise<GuardToolResult>;
  readonly tools: Readonly<
    Record<string, (args: Record<string, unknown>) => Promise<GuardToolResult>>
  >;
  exportMerkleBatch(options?: {
    ledgerId?: string;
    timestamp?: string;
    signingKey?: CxpPrivateKey;
  }): GuardMerkleBatch;
  attenuate(
    childKid: string,
    childScope: CapabilityScope,
    options?: GuardAttenuationOptions
  ): ReturnType<typeof attenuateSubAgentHandoff>;
  childGate(
    childScope: CapabilityScope,
    options?: GuardAttenuationOptions & { childKid?: string }
  ): Promise<AdapterGateContext>;
  close(): Promise<void>;
}

export type GuardServerPromise = Promise<GuardProtectedMcpServer> & GuardProtectedMcpServer;

interface ResolvedStores {
  readonly nonceStore: GateNonceStore;
  readonly velocityTracker: GateVelocityTracker;
  readonly close: () => Promise<void>;
}

const GUARD_OPTION_KEYS = new Set<string>([
  "store",
  "pqMode",
  "budgetUsd",
  "windowSeconds",
  "requireMandate",
  "requireNativePq",
  "tools",
]);

const DEFAULT_ALLOWED_ENVS = [
  "unspecified",
  "default",
  "dev",
  "development",
  "staging",
  "stage",
  "prod",
  "production",
  "test",
  "testing",
  "local",
] as const;

const HIGH_FINITE_CAP = 1e12;
const HIGH_CALL_CAP = 1_000_000;

let pqDiagnosticLogged = false;

type PqBackend = "native" | "pure-JS";

function pqBackendForAlgorithm(algorithm: string): PqBackend {
  const is87 = algorithm === "hybrid-ecdsa-p384-mldsa87";
  const native = is87 ? hasNativeMlDsa87() : hasNativeMlDsa65();
  return native ? "native" : "pure-JS";
}

function logPqDiagnostic(algorithm: string): void {
  if (pqDiagnosticLogged) return;
  pqDiagnosticLogged = true;
  if (process.env.CXP_DEBUG !== "1") return;
  const is87 = algorithm === "hybrid-ecdsa-p384-mldsa87";
  const label = is87 ? "ML-DSA-87" : "ML-DSA-65";
  process.stderr.write(`[cxp] ${label} backend: ${pqBackendForAlgorithm(algorithm)}\n`);
}

/**
 * Resolves a store DSN fail-closed. Only the literal `"memory"` selects
 * in-process memory stores; Redis/PostgreSQL must answer a liveness probe or
 * bootstrap throws. No silent memory fallback.
 */
export async function resolveStores(store: StoreDsn | undefined): Promise<ResolvedStores> {
  const dsn = store ?? "memory";
  if (dsn === "memory") {
    return {
      nonceStore: new InMemoryNonceStore(),
      velocityTracker: new InMemoryVelocityTracker(),
      close: async () => {},
    };
  }
  if (typeof dsn !== "string") {
    throw new Error("CXP guard store DSN must be a string");
  }
  if (dsn.startsWith("redis://") || dsn.startsWith("rediss://")) {
    const stores = createRedisStores({ url: dsn });
    try {
      await stores.client.connect();
      const pong = await stores.client.command(["PING"]);
      if (pong !== "PONG") {
        throw new Error(`Redis PING returned unexpected reply: ${String(pong)}`);
      }
    } catch (err) {
      await stores.close().catch(() => {});
      throw new Error(
        `CXP guard store unreachable (redis): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    return {
      nonceStore: stores.nonceStore,
      velocityTracker: stores.velocityTracker,
      close: stores.close,
    };
  }
  if (dsn.startsWith("postgres://") || dsn.startsWith("postgresql://")) {
    const stores = createPostgresStores({ connectionString: dsn });
    try {
      await stores.client.query("SELECT 1");
    } catch (err) {
      await stores.close().catch(() => {});
      throw new Error(
        `CXP guard store unreachable (postgres): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    return {
      nonceStore: stores.nonceStore,
      velocityTracker: stores.velocityTracker,
      close: stores.close,
    };
  }
  throw new Error(
    `Unsupported CXP guard store DSN: ${String(dsn)} (expected "memory", redis://, postgres://, or postgresql://)`
  );
}

function validatePositiveFinite(name: string, value: number): void {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new RangeError(`CXP guard ${name} must be a non-negative finite number`);
  }
}

function buildToolPolicies(
  tools: Readonly<Record<string, GuardToolPolicy>> | undefined,
  globalCap: number,
  budgetProvided: boolean
): Readonly<Record<string, ToolPolicyContract>> | undefined {
  if (!tools || Object.keys(tools).length === 0) return undefined;
  const policies: Record<string, ToolPolicyContract> = {};
  for (const [tool, cfg] of Object.entries(tools)) {
    if (!cfg || typeof cfg !== "object") {
      throw new TypeError(`CXP guard tool policy for ${tool} must be an object`);
    }
    const predicates: ArgumentPredicate[] = [];
    let monetary: ToolPolicyContract["monetary"] | undefined;

    if (cfg.maxAmountUsd !== undefined) {
      validatePositiveFinite(`tools.${tool}.maxAmountUsd`, cfg.maxAmountUsd);
      monetary = { path: "amount_usd", scale: 1 };
      // Only add the per-tool lte predicate when it tightens the global cap;
      // when equal, the scope cap emits the canonical amount_cap_exceeded reason.
      if (!budgetProvided || cfg.maxAmountUsd < globalCap) {
        predicates.push({ path: "amount_usd", op: "lte", value: cfg.maxAmountUsd });
      }
    }

    if (cfg.allowSql !== undefined) {
      if (cfg.allowSql === "read") {
        predicates.push({
          path: "sql",
          op: "not_regex",
          normalize: "sql",
          value:
            "\\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|COMMIT|ROLLBACK)\\b",
        });
        predicates.push({
          path: "sql",
          op: "regex",
          normalize: "sql",
          value: "^(SELECT|WITH)\\b",
        });
      } else if (cfg.allowSql === "write") {
        predicates.push({
          path: "sql",
          op: "not_regex",
          normalize: "sql",
          value: "\\b(DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|PRAGMA)\\b",
        });
        predicates.push({
          path: "sql",
          op: "regex",
          normalize: "sql",
          value: "^(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|REPLACE)\\b",
        });
      } else if (cfg.allowSql !== "ddl") {
        throw new Error(`Invalid CXP guard allowSql mode for ${tool}: ${String(cfg.allowSql)}`);
      }
    }

    if (cfg.roles !== undefined) {
      if (!Array.isArray(cfg.roles)) {
        throw new TypeError(`CXP guard tools.${tool}.roles must be an array`);
      }
      predicates.push({
        path: "role",
        op: "in",
        value: [...cfg.roles],
      });
    }

    if (monetary !== undefined || predicates.length > 0) {
      policies[tool] = {
        tool,
        ...(monetary !== undefined ? { monetary } : {}),
        ...(predicates.length > 0 ? { predicates } : {}),
      };
    }
  }
  return Object.keys(policies).length > 0 ? policies : undefined;
}

interface PlainGuardServer {
  readonly gate: AdapterGateContext;
  readonly middleware: McpGateMiddleware;
  readonly mlDsa65Backend: string;
  readonly tools: Readonly<Record<string, (args: Record<string, unknown>) => Promise<GuardToolResult>>>;
  callTool(
    name: string,
    args: Record<string, unknown>,
    callOptions?: { mandate?: ExecutionMandate; rpcId?: string | number }
  ): Promise<GuardToolResult>;
  exportMerkleBatch(options?: {
    ledgerId?: string;
    timestamp?: string;
    signingKey?: CxpPrivateKey;
  }): GuardMerkleBatch;
  attenuate(
    childKid: string,
    childScope: CapabilityScope,
    options?: GuardAttenuationOptions
  ): ReturnType<typeof attenuateSubAgentHandoff>;
  childGate(
    childScope: CapabilityScope,
    options?: GuardAttenuationOptions & { childKid?: string }
  ): Promise<AdapterGateContext>;
  close(): Promise<void>;
}

function buildPlainServer(
  handlers: Record<string, (args: any) => unknown>,
  gateOptions: AdapterGateOptions,
  closeStores: () => Promise<void>,
  mlDsa65Backend: string
): PlainGuardServer {
  const gate = createAdapterGate(gateOptions);
  const middleware = createMcpGateMiddleware(gateOptions, gate);
  const requireMandate = gateOptions.requireMandate ?? false;
  const receipts: ExecutionReceipt[] = [];

  async function callTool(
    name: string,
    args: Record<string, unknown>,
    callOptions: { mandate?: ExecutionMandate; rpcId?: string | number } = {}
  ): Promise<GuardToolResult> {
    const payload = buildMcpToolCallPayload(name, args, {
      rpcId: callOptions.rpcId ?? `mcp_${Date.now().toString(36)}`,
    });
    const incomingMandate = callOptions.mandate;
    const result =
      incomingMandate === undefined && requireMandate
        ? await gate.evaluateMissingMandate(payload)
        : await gate.evaluate(payload, incomingMandate);
    if (result.receipt !== undefined) receipts.push(result.receipt);
    if (isDenied(result)) {
      const body = formatDenial(result);
      return {
        ...body,
        isError: true,
        content: [{ type: "text", text: JSON.stringify(body) }],
        structuredContent: body,
      };
    }
    const handler = handlers[name];
    if (typeof handler !== "function") {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(unknownToolBody(name)) }],
      };
    }
    const value = await handler(args);
    const base: McpToolResultLike =
      value !== null && typeof value === "object" && "content" in (value as object)
        ? (value as McpToolResultLike)
        : {
            content: [
              { type: "text", text: typeof value === "string" ? value : JSON.stringify(value) },
            ],
          };
    return {
      ...base,
      decision: result.decision,
      reason: result.reason,
      receipt_sha256: result.receiptSha256,
      receipt: result.receipt,
    };
  }

  const tools: Record<string, (args: Record<string, unknown>) => Promise<GuardToolResult>> = {};
  for (const name of Object.keys(handlers)) {
    tools[name] = (args) => callTool(name, args);
  }

  function exportMerkleBatch(
    options: { ledgerId?: string; timestamp?: string; signingKey?: CxpPrivateKey } = {}
  ): GuardMerkleBatch {
    const ledgerId = options.ledgerId ?? "cxp_guard";
    const tree = buildMerkleTree(receipts);
    const key = options.signingKey ?? gate.gatePrivateKey;
    const sth = signTreeHead(key, {
      ledgerId,
      treeSize: tree.treeSize,
      rootHash: tree.rootHash,
      ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
    });
    return {
      ledgerId,
      tree,
      sth,
      receiptCount: receipts.length,
      receipts: [...receipts],
    };
  }

  function attenuate(
    childKid: string,
    childScope: CapabilityScope,
    options: GuardAttenuationOptions = {}
  ): ReturnType<typeof attenuateSubAgentHandoff> {
    return attenuateSubAgentHandoff({
      parentPrivateKey: gate.agentPrivateKey,
      parentChain: gate.delegationChain,
      childKid,
      childScope,
      ...(options.grantId !== undefined ? { grantId: options.grantId } : {}),
      ...(options.notBefore !== undefined ? { notBefore: options.notBefore } : {}),
      ...(options.expiresAt !== undefined ? { expiresAt: options.expiresAt } : {}),
    });
  }

  async function childGate(
    childScope: CapabilityScope,
    options: GuardAttenuationOptions & { childKid?: string } = {}
  ): Promise<AdapterGateContext> {
    const kid = options.childKid ?? "cxp_child_agent";
    const childKeyPair = generateKeyPair({ alg: gate.agentPrivateKey.alg, kid });
    const handoff = attenuate(kid, childScope, options);
    const parentBody = gate.delegationChain[gate.delegationChain.length - 1]!.body;
    const childEntry = publicKeyToPrincipalEntry(childKeyPair.publicKey, "ai-agent", {
      notBefore: parentBody.not_before,
      notAfter: parentBody.expires_at,
    });
    const directory = await gate.resolveDirectory();
    const mergedDirectory = {
      ...directory,
      keys: directory.keys.some((k) => k.kid === kid)
        ? [...directory.keys]
        : [...directory.keys, childEntry],
    };
    return createAdapterGate({
      mode: gate.mode,
      agentPrivateKey: childKeyPair.privateKey,
      delegationChain: handoff.chain,
      gatePrivateKey: gate.gatePrivateKey,
      directory: mergedDirectory,
      nonceStore: gate.options.nonceStore,
      velocityTracker: gate.options.velocityTracker,
      ...(gate.options.toolPolicies !== undefined ? { toolPolicies: gate.options.toolPolicies } : {}),
      ...(gate.options.requireToolPolicyContract !== undefined
        ? { requireToolPolicyContract: gate.options.requireToolPolicyContract }
        : {}),
      ...(gate.options.ttlSeconds !== undefined ? { ttlSeconds: gate.options.ttlSeconds } : {}),
      ...(gate.options.requireMandate !== undefined
        ? { requireMandate: gate.options.requireMandate }
        : {}),
      ...(gate.options.onReceipt !== undefined ? { onReceipt: gate.options.onReceipt } : {}),
      algorithm: gate.agentPrivateKey.alg,
    });
  }

  return {
    gate,
    middleware,
    mlDsa65Backend,
    tools,
    callTool,
    exportMerkleBatch,
    attenuate,
    childGate,
    close: closeStores,
  };
}

async function bootstrapGuard(
  handlers: Record<string, (args: any) => unknown>,
  options: GuardOptions
): Promise<PlainGuardServer> {
  const handlerNames = Object.keys(handlers);
  if (handlerNames.length === 0) {
    throw new Error("CXP guard protectMcpServer requires at least one tool handler");
  }
  const pqMode: PqMode = options.pqMode ?? "compliance";
  if (pqMode !== "compliance" && pqMode !== "cnsa20" && pqMode !== "classical") {
    throw new Error(`Unknown CXP guard pqMode: ${String(pqMode)}`);
  }
  if (pqMode === "classical") {
    throw new Error(
      'CXP guard pqMode "classical" is not permitted: CXP-001 requires hybrid post-quantum signatures for machine principals'
    );
  }
  const algorithm =
    pqMode === "cnsa20" ? "hybrid-ecdsa-p384-mldsa87" : "hybrid-ecdsa-p256-mldsa65";
  logPqDiagnostic(algorithm);
  if (options.requireNativePq) {
    const is87 = algorithm === "hybrid-ecdsa-p384-mldsa87";
    const hasNative = is87 ? hasNativeMlDsa87() : hasNativeMlDsa65();
    if (!hasNative) {
      throw new Error(
        `CXP guard requireNativePq requires a native ${is87 ? "ML-DSA-87" : "ML-DSA-65"} binding`
      );
    }
  }
  const mlDsa65Backend = pqBackendForAlgorithm("hybrid-ecdsa-p256-mldsa65");

  const budgetProvided = options.budgetUsd !== undefined;
  if (budgetProvided) validatePositiveFinite("budgetUsd", options.budgetUsd as number);
  const globalCap = budgetProvided ? (options.budgetUsd as number) : HIGH_FINITE_CAP;
  const windowSeconds = options.windowSeconds ?? 60;
  if (!Number.isInteger(windowSeconds) || windowSeconds < 1) {
    throw new RangeError("CXP guard windowSeconds must be a positive integer");
  }

  const toolPolicies = buildToolPolicies(options.tools, globalCap, budgetProvided);
  const scope = {
    allowed_tools: handlerNames,
    allowed_envs: [...DEFAULT_ALLOWED_ENVS],
    max_amount_usd: globalCap,
    max_window_spend_usd: globalCap,
    max_calls_per_window: HIGH_CALL_CAP,
    window_seconds: windowSeconds,
    require_human_quorum: false,
  };

  const resolved = await resolveStores(options.store);
  const gateOptions: AdapterGateOptions = {
    defaultScope: scope,
    algorithm,
    nonceStore: resolved.nonceStore,
    velocityTracker: resolved.velocityTracker,
    requireMandate: options.requireMandate ?? false,
    ...(toolPolicies !== undefined ? { toolPolicies } : {}),
  };
  return buildPlainServer(handlers, gateOptions, resolved.close, mlDsa65Backend);
}

function protectGuardedMcpServer(
  handlers: Record<string, (args: any) => unknown>,
  options: GuardOptions
): GuardServerPromise {
  let current: PlainGuardServer | undefined;
  const promise = bootstrapGuard(handlers, options).then((server) => {
    current = server;
    return server as unknown as GuardProtectedMcpServer;
  }) as GuardServerPromise;
  // Suppress unhandled rejection noise until the caller awaits or calls a tool.
  promise.catch(() => {});

  Object.defineProperties(promise, {
    gate: {
      enumerable: true,
      get() {
        if (!current) {
          throw new Error(
            "CXP guard server is not ready yet; await protectMcpServer(...) before reading gate"
          );
        }
        return current.gate;
      },
    },
    middleware: {
      enumerable: true,
      get() {
        if (!current) {
          throw new Error(
            "CXP guard server is not ready yet; await protectMcpServer(...) before reading middleware"
          );
        }
        return current.middleware;
      },
    },
    tools: {
      enumerable: true,
      get() {
        const out: Record<string, (args: Record<string, unknown>) => Promise<GuardToolResult>> = {};
        for (const name of Object.keys(handlers)) {
          out[name] = (args) => promise.callTool(name, args);
        }
        return out;
      },
    },
    mlDsa65Backend: {
      enumerable: true,
      get() {
        return pqBackendForAlgorithm("hybrid-ecdsa-p256-mldsa65");
      },
    },
    callTool: {
      enumerable: true,
      value: (
        name: string,
        args: Record<string, unknown>,
        callOptions?: { mandate?: ExecutionMandate; rpcId?: string | number }
      ) => promise.then((server) => server.callTool(name, args, callOptions)),
    },
    exportMerkleBatch: {
      enumerable: true,
      value: (
        options?: { ledgerId?: string; timestamp?: string; signingKey?: CxpPrivateKey }
      ) => promise.then((server) => server.exportMerkleBatch(options)),
    },
    attenuate: {
      enumerable: true,
      value: (
        childKid: string,
        childScope: CapabilityScope,
        options?: GuardAttenuationOptions
      ) => promise.then((server) => server.attenuate(childKid, childScope, options)),
    },
    childGate: {
      enumerable: true,
      value: (
        childScope: CapabilityScope,
        options?: GuardAttenuationOptions & { childKid?: string }
      ) => promise.then((server) => server.childGate(childScope, options)),
    },
    close: {
      enumerable: true,
      value: () => promise.then((server) => server.close()),
    },
  });
  return promise;
}

/**
 * One-call MCP server guard.
 *
 * For backward compatibility this entrypoint also accepts the legacy
 * `AdapterGateOptions` object (e.g. `agentPrivateKey`, `defaultScope`,
 * `directory`, `toolPolicies`) and forwards it to the synchronous adapter
 * server. Guard options (`store`, `pqMode`, `budgetUsd`, `windowSeconds`,
 * `tools`, `requireMandate`, and `requireNativePq` with no legacy keys) route
 * through the fail-closed resolver facade.
 */
export function protectMcpServer(
  handlers: Record<string, (args: any) => unknown>,
  options: GuardOptions | AdapterGateOptions | Record<string, unknown> = {}
): any {
  const opts = (options ?? {}) as Record<string, unknown>;
  const isLegacy = Object.keys(opts).some((key) => !GUARD_OPTION_KEYS.has(key));
  if (isLegacy) {
    return protectMcpServerLegacy(
      handlers as McpToolHandlers,
      opts as unknown as AdapterGateOptions
    );
  }
  return protectGuardedMcpServer(handlers, opts as GuardOptions);
}
