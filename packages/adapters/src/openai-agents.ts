/**
 * OpenAI Agents SDK tool and handoff enforcement.
 *
 * No OpenAI package import is required: wrap any FunctionTool-like object
 * exposing `invoke(ctx, input)` and any Handoff-like object exposing
 * `onInvoke(ctx, input)`. Every tool invocation is evaluated by CXP before the
 * handler can run; handoffs enforce strictly monotonic delegation attenuation
 * and throw before any widening grant is signed.
 */
import type {
  CapabilityScope,
  DelegationGrant,
  GateEvaluationResult,
} from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  contextRpcId,
  createAdapterGate,
  createToolWrapper,
  CxpAdapterDeniedError,
  isDenied,
  parseToolInput,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";
import { attenuateSubAgentHandoff, type SubAgentHandoffResult } from "./handoff.ts";

export interface OpenAIAgentsToolLike {
  readonly name?: string;
  readonly description?: string;
  invoke(ctx: unknown, input: unknown): unknown | Promise<unknown>;
  [key: string]: unknown;
}

export interface OpenAIAgentsHandoffLike {
  readonly targetName?: string;
  readonly agentName?: string;
  onInvoke(ctx: unknown, input: unknown): unknown | Promise<unknown>;
  [key: string]: unknown;
}

export interface OpenAIAgentsCallContext {
  readonly toolCallId?: string | number;
  readonly tool_call_id?: string | number;
  readonly callId?: string | number;
  readonly call_id?: string | number;
  readonly [key: string]: unknown;
}

export interface OpenAIAgentsHandoffOptions extends AdapterGateOptions {
  readonly childScope: CapabilityScope;
  readonly childKid?: string;
  readonly targetName?: string;
  readonly grantId?: string;
  readonly notBefore?: string;
  readonly expiresAt?: string;
}

export interface ProtectedOpenAIAgentsHandoff {
  readonly handoff: OpenAIAgentsHandoffLike;
  readonly chain: readonly DelegationGrant[];
  readonly childGrant: DelegationGrant;
  readonly parentGrant: DelegationGrant;
  readonly childKid: string;
  readonly childScope: CapabilityScope;
}

const OPENAI_RPC_ID_KEYS = ["toolCallId", "tool_call_id", "callId", "call_id"] as const;

function resolveToolName(tool: OpenAIAgentsToolLike, fallback: string): string {
  return typeof tool.name === "string" && tool.name.length > 0 ? tool.name : fallback;
}

/**
 * Wraps an OpenAI Agents SDK FunctionTool so every invocation is evaluated by
 * CXP before `invoke` can run. Denied calls throw `CxpAdapterDeniedError`.
 */
export function wrapOpenAIAgentsTool<T extends OpenAIAgentsToolLike>(
  tool: T,
  options: AdapterGateOptions & { readonly toolName?: string },
  existingGate?: AdapterGateContext
): T {
  const wrapper = createToolWrapper({
    toolName: options.toolName ?? resolveToolName(tool, "unknown_tool"),
    options,
    ...(existingGate !== undefined ? { existingGate } : {}),
    extractor: {
      extract: (input, ctx) => ({
        args: parseToolInput(input),
        rpcId: contextRpcId(ctx, OPENAI_RPC_ID_KEYS),
      }),
    },
  });
  const { toolName: name } = wrapper;

  const wrapped = Object.create(Object.getPrototypeOf(tool)) as OpenAIAgentsToolLike;
  Object.assign(wrapped, tool, {
    name,
    invoke: async (ctx: unknown, input: unknown) => {
      await wrapper.enforce(input, ctx);
      return tool.invoke(ctx, input);
    },
  });
  return wrapped as T;
}

export function wrapOpenAIAgentsTools(
  tools: readonly OpenAIAgentsToolLike[],
  options: AdapterGateOptions
): OpenAIAgentsToolLike[];
export function wrapOpenAIAgentsTools(
  tools: Readonly<Record<string, OpenAIAgentsToolLike>>,
  options: AdapterGateOptions
): Record<string, OpenAIAgentsToolLike>;
export function wrapOpenAIAgentsTools(
  tools: readonly OpenAIAgentsToolLike[] | Readonly<Record<string, OpenAIAgentsToolLike>>,
  options: AdapterGateOptions
): OpenAIAgentsToolLike[] | Record<string, OpenAIAgentsToolLike> {
  const gate = createAdapterGate(options);
  if (Array.isArray(tools)) {
    return tools.map((tool) => wrapOpenAIAgentsTool(tool, options, gate));
  }
  const out: Record<string, OpenAIAgentsToolLike> = {};
  for (const [name, tool] of Object.entries(tools)) {
    out[name] = wrapOpenAIAgentsTool(tool, { ...options, toolName: name }, gate);
  }
  return out;
}

/**
 * Protects an OpenAI Agents SDK handoff. Attenuation is computed up front: a
 * child scope that widens the parent throws before any grant is signed. The
 * wrapped `onInvoke` also evaluates the handoff itself through CXP.
 */
export function protectOpenAIAgentsHandoff(
  handoff: OpenAIAgentsHandoffLike,
  options: OpenAIAgentsHandoffOptions,
  existingGate?: AdapterGateContext
): ProtectedOpenAIAgentsHandoff {
  const {
    childScope,
    childKid: explicitChildKid,
    targetName,
    grantId,
    notBefore,
    expiresAt,
    ...gateOptions
  } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = existingGate ?? createAdapterGate(gateOptions as AdapterGateOptions);
  const childKid = explicitChildKid ?? "cxp_child_agent";
  const attenuated: SubAgentHandoffResult = attenuateSubAgentHandoff({
    parentPrivateKey: gate.agentPrivateKey,
    parentChain: gate.delegationChain,
    childKid,
    childScope,
    ...(grantId !== undefined ? { grantId } : {}),
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  });
  const target =
    targetName ??
    (typeof handoff.targetName === "string" ? handoff.targetName : undefined) ??
    (typeof handoff.agentName === "string" ? handoff.agentName : undefined) ??
    "handoff";

  const wrapped = Object.create(Object.getPrototypeOf(handoff)) as OpenAIAgentsHandoffLike;
  Object.assign(wrapped, handoff, {
    onInvoke: async (ctx: unknown, input: unknown) => {
      const rpcId = contextRpcId(ctx, OPENAI_RPC_ID_KEYS);
      const rpc = rpcId !== undefined ? { rpcId } : {};
      let result: GateEvaluationResult;
      try {
        const args = parseToolInput(input);
        result = await gate.evaluate(
          buildMcpToolCallPayload(`handoff:${target}`, args, rpc)
        );
      } catch {
        result = await gate.evaluateRejected(
          buildMcpToolCallPayload(`handoff:${target}`, {}, rpc),
          "adapter_extract_failed"
        );
      }
      if (isDenied(result)) {
        throw new CxpAdapterDeniedError(result);
      }
      return handoff.onInvoke(ctx, input);
    },
  });

  return {
    handoff: wrapped,
    chain: attenuated.chain,
    childGrant: attenuated.childGrant,
    parentGrant: attenuated.parentGrant,
    childKid,
    childScope,
  };
}
