/**
 * Terraform control-plane execution-sink enforcement.
 *
 * No `terraform` / HashiCorp package import is required. CXP sits at the CLI
 * subprocess choke point, parsing `plan` / `apply` / `destroy` invocations and
 * evaluating a deterministic `terraform.<verb>` operation before the command
 * can mutate real infrastructure. Denied calls throw `CxpAdapterDeniedError`
 * and never reach the runner.
 *
 * Plan→apply TOCTOU sealing: `terraform show -json <plan>` output is
 * RFC 8785-canonicalized and SHA-256 hashed into `plan_sha256`, which is bound
 * into the operation payload (and therefore into a detached mandate's
 * `mutation_sha256`). Applying a drifted plan fails closed.
 *
 * Scope mapping reuses existing CXP capability-scope primitives:
 *   - `allowed_tools`   → verb gate (`terraform.plan`, `terraform.apply`, `terraform.destroy`)
 *   - `allowed_envs`    → environment gate (`default`, `prod`, …)
 *   - `arg_constraints` → workspace / plan_sha256 / args predicates
 */
import { createHash } from "node:crypto";
import { canonicalizeJson, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import type { ExecutionMandate, GateEvaluationResult } from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export type TerraformVerb = "plan" | "apply" | "destroy";

export const CXP_TERRAFORM_CALL_RPC_ID = "cxp_terraform_call";
export const DEFAULT_TERRAFORM_TOOL_PREFIX = "terraform";
export const TERRAFORM_VERBS: ReadonlySet<string> = new Set(["plan", "apply", "destroy"]);

export interface TerraformCall {
  readonly args: readonly string[];
  /** Full `terraform show -json <plan>` output (object or JSON string). Required for `apply`. */
  readonly planJson?: unknown;
  readonly workspace?: string;
  readonly env?: string;
}

export type TerraformCallInput = readonly string[] | string | TerraformCall;

export type TerraformRunner<TResult = unknown> = (
  args: readonly string[]
) => TResult | Promise<TResult>;

export interface TerraformOperation {
  readonly verb: TerraformVerb;
  readonly args: readonly string[];
  readonly workspace?: string;
  readonly env?: string;
  readonly planFile?: string;
  readonly planSha256?: string;
}

export interface TerraformPayloadOptions {
  readonly env?: string;
  readonly workspace?: string;
  readonly toolNamePrefix?: string;
}

export interface TerraformAdapterOptions extends AdapterGateOptions, TerraformPayloadOptions {
  /**
   * Resolve a detached CXP mandate for this invocation (e.g. a human-approved
   * apply bound to a specific `plan_sha256`). When omitted the adapter mints a
   * mandate from the configured agent key. Replays return `mandate_replay_detected`.
   */
  readonly resolveMandate?: (
    call: TerraformCall,
    operation: TerraformOperation
  ) => ExecutionMandate | undefined | Promise<ExecutionMandate | undefined>;
}

const FLAGS_WITH_VALUE = new Set<string>([
  "-var",
  "-var-file",
  "-target",
  "-replace",
  "-state",
  "-state-out",
  "-backup",
  "-parallelism",
  "-lock-timeout",
  "-chdir",
]);

/** RFC 8785 canonical SHA-256 of a full `terraform show -json` plan. */
export function hashTerraformPlan(plan: unknown): string {
  let bytes: Uint8Array;
  if (typeof plan === "string" || plan instanceof Uint8Array) {
    const text = typeof plan === "string" ? plan : new TextDecoder().decode(plan);
    const canonical = canonicalizeJson(text);
    bytes = new TextEncoder().encode(canonical);
  } else {
    bytes = canonicalizeToBytes(plan);
  }
  return createHash("sha256").update(bytes).digest("hex");
}

function normalizeTerraformCall(input: TerraformCallInput | undefined): TerraformCall {
  if (typeof input === "string") {
    const trimmed = input.trim();
    return { args: trimmed.length > 0 ? trimmed.split(/\s+/) : [] };
  }
  if (Array.isArray(input)) {
    return { args: input.every((arg) => typeof arg === "string") ? [...input] : [] };
  }
  if (input !== null && typeof input === "object") {
    const rec = input as unknown as Record<string, unknown>;
    const rawArgs = rec.args;
    if (!Array.isArray(rawArgs) || !rawArgs.every((arg) => typeof arg === "string")) {
      return { args: [] };
    }
    const call: { -readonly [K in keyof TerraformCall]: TerraformCall[K] } = {
      args: [...rawArgs],
    };
    if (rec.planJson !== undefined) call.planJson = rec.planJson;
    if (typeof rec.workspace === "string" && rec.workspace.length > 0) call.workspace = rec.workspace;
    if (typeof rec.env === "string" && rec.env.length > 0) call.env = rec.env;
    return call;
  }
  return { args: [] };
}

/**
 * Parses a Terraform CLI invocation into a canonical operation. Unknown verbs,
 * malformed flags, and unexpected positional arguments fail closed (`undefined`).
 */
export function parseTerraformCli(input: TerraformCallInput): TerraformOperation | undefined {
  const call = normalizeTerraformCall(input);
  const args = call.args;
  if (args.length === 0) return undefined;

  let verbIndex = -1;
  for (let i = 0; i < args.length; i++) {
    if (!args[i]!.startsWith("-")) {
      verbIndex = i;
      break;
    }
  }
  if (verbIndex < 0) return undefined;
  const verbRaw = args[verbIndex]!;
  if (!TERRAFORM_VERBS.has(verbRaw)) return undefined;
  const verb = verbRaw as TerraformVerb;
  const rest = args.slice(verbIndex + 1);

  let planFile: string | undefined;
  let workspaceFlag: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i]!;
    if (token === "-workspace" || token === "--workspace") {
      if (i + 1 >= rest.length) return undefined;
      workspaceFlag = rest[++i]!;
      continue;
    }
    if (token.startsWith("-workspace=") || token.startsWith("--workspace=")) {
      workspaceFlag = token.slice(token.indexOf("=") + 1);
      continue;
    }
    if (token === "-out" || token === "--out") {
      if (i + 1 >= rest.length) return undefined;
      const value = rest[++i]!;
      if (verb === "plan") planFile = value;
      continue;
    }
    if (token.startsWith("-out=") || token.startsWith("--out=")) {
      const value = token.slice(token.indexOf("=") + 1);
      if (verb === "plan") planFile = value;
      continue;
    }
    if (token.startsWith("-")) {
      if (!token.includes("=") && FLAGS_WITH_VALUE.has(token)) {
        if (i + 1 >= rest.length) return undefined;
        i++;
      }
      continue;
    }
    if (verb === "apply") {
      if (planFile !== undefined) return undefined;
      planFile = token;
      continue;
    }
    return undefined;
  }

  if (planFile !== undefined && planFile.length === 0) return undefined;
  if (workspaceFlag !== undefined && workspaceFlag.length === 0) return undefined;

  let planSha256: string | undefined;
  if (verb === "apply" && call.planJson !== undefined) {
    planSha256 = hashTerraformPlan(call.planJson);
  }

  return {
    verb,
    args: [...args],
    ...(call.workspace !== undefined
      ? { workspace: call.workspace }
      : workspaceFlag !== undefined
        ? { workspace: workspaceFlag }
        : {}),
    ...(call.env !== undefined ? { env: call.env } : {}),
    ...(planFile !== undefined ? { planFile } : {}),
    ...(planSha256 !== undefined ? { planSha256 } : {}),
  };
}

/** Builds a deterministic MCP tool-call payload for a Terraform operation. */
export function buildTerraformPayload(
  operation: TerraformOperation,
  options: TerraformPayloadOptions = {}
): Record<string, unknown> {
  if (operation.verb === "apply" && !operation.planSha256) {
    throw new Error("Terraform apply payload requires plan_sha256 from a canonicalized plan JSON");
  }
  const prefix = options.toolNamePrefix ?? DEFAULT_TERRAFORM_TOOL_PREFIX;
  const args: Record<string, unknown> = {
    verb: operation.verb,
    args: [...operation.args],
    workspace: operation.workspace ?? options.workspace ?? "default",
    env: operation.env ?? options.env ?? "default",
  };
  if (operation.planFile !== undefined) args.plan_file = operation.planFile;
  if (operation.planSha256 !== undefined) args.plan_sha256 = operation.planSha256;
  return buildMcpToolCallPayload(`${prefix}.${operation.verb}`, args, {
    rpcId: CXP_TERRAFORM_CALL_RPC_ID,
  });
}

/** Evaluates a Terraform operation through a CXP gate without throwing on DENY. */
export async function evaluateTerraformOperation(
  operation: TerraformOperation,
  gate: AdapterGateContext,
  options: TerraformPayloadOptions = {},
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  return gate.evaluate(buildTerraformPayload(operation, options), incomingMandate);
}

interface TerraformRuntime {
  readonly gate: AdapterGateContext;
  readonly payloadOptions: TerraformPayloadOptions;
  readonly resolveMandate?: TerraformAdapterOptions["resolveMandate"];
}

function buildRuntime(
  options: TerraformAdapterOptions,
  existingGate?: AdapterGateContext
): TerraformRuntime {
  const { env, workspace, toolNamePrefix, resolveMandate, ...gateOptions } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const payloadOptions: TerraformPayloadOptions = {
    ...(env !== undefined ? { env } : {}),
    ...(workspace !== undefined ? { workspace } : {}),
    ...(toolNamePrefix !== undefined ? { toolNamePrefix } : {}),
  };
  if (existingGate) {
    return { gate: existingGate, payloadOptions, resolveMandate };
  }
  const gate = createAdapterGate(gateOptions);
  return { gate, payloadOptions, resolveMandate };
}

function extractTerraformShowPlan(output: unknown): Record<string, unknown> {
  let raw: unknown = output;
  if (raw instanceof Uint8Array) {
    try {
      raw = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    } catch {
      throw new Error("terraform show output is not valid UTF-8");
    }
  }
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    if (typeof rec.exitCode === "number" && rec.exitCode !== 0) {
      throw new Error("terraform show failed");
    }
    if (typeof rec.stdout === "string") raw = rec.stdout;
    else if (typeof rec.json === "string") raw = rec.json;
    else if (rec.json !== null && typeof rec.json === "object") raw = rec.json;
    else raw = rec;
  }
  if (typeof raw === "string") {
    const canonical = canonicalizeJson(raw);
    raw = JSON.parse(canonical);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("terraform show returned invalid plan JSON");
  }
  const plan = raw as Record<string, unknown>;
  if (
    !("format_version" in plan) &&
    !("planned_values" in plan) &&
    !("resource_changes" in plan) &&
    !("prior_state" in plan) &&
    !("configuration" in plan) &&
    !("terraform_version" in plan)
  ) {
    throw new Error("terraform show output is not a plan document");
  }
  return plan;
}

/**
 * Wraps a Terraform CLI subprocess runner `(args) => result` so every
 * `plan` / `apply` / `destroy` invocation is gated before the command runs.
 * `apply` requires a plan file; the wrapper hashes `terraform show -json
 * <planFile>` itself so `plan_sha256` binds the actual file contents. Unknown
 * verbs and missing/malformed plans fail closed.
 */
export function wrapTerraformCli<TResult>(
  run: TerraformRunner<TResult>,
  options: TerraformAdapterOptions,
  existingGate?: AdapterGateContext
): (input: TerraformCallInput) => Promise<TResult> {
  const runtime = buildRuntime(options, existingGate);
  return async (input: TerraformCallInput): Promise<TResult> => {
    const call = normalizeTerraformCall(input);

    let operation: TerraformOperation | undefined;
    try {
      operation = parseTerraformCli(call);
    } catch {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "terraform.unknown", args: call.args },
        "invalid_terraform_plan_json"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (!operation) {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "terraform.unknown", args: call.args },
        "unknown_terraform_operation"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (operation.verb === "apply") {
      if (!operation.planFile) {
        const rejected = await runtime.gate.evaluateRejected(
          {
            tool: "terraform.apply",
            args: call.args,
            workspace: operation.workspace ?? runtime.payloadOptions.workspace ?? "default",
            env: operation.env ?? runtime.payloadOptions.env ?? "default",
          },
          "missing_terraform_plan_json"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
      try {
        const shown = await run(["show", "-json", operation.planFile]);
        operation = {
          ...operation,
          planSha256: hashTerraformPlan(extractTerraformShowPlan(shown)),
        };
      } catch {
        const rejected = await runtime.gate.evaluateRejected(
          {
            tool: "terraform.apply",
            args: call.args,
            workspace: operation.workspace ?? runtime.payloadOptions.workspace ?? "default",
            env: operation.env ?? runtime.payloadOptions.env ?? "default",
          },
          "invalid_terraform_plan_json"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const payload = buildTerraformPayload(operation, runtime.payloadOptions);
    const hasResolver = runtime.resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await runtime.resolveMandate!(call, operation);
      } catch {
        const rejected = await runtime.gate.evaluateRejected(
          payload,
          "mandate_resolve_failed"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const result =
      hasResolver && mandate == null
        ? await runtime.gate.evaluateMissingMandate(payload)
        : await runtime.gate.evaluate(payload, mandate);
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    return run([...call.args]);
  };
}

/** Alias for `wrapTerraformCli`. */
export const wrapTerraformSubprocess = wrapTerraformCli;
/** Alias for `wrapTerraformCli`. */
export const wrapTerraformSink = wrapTerraformCli;
