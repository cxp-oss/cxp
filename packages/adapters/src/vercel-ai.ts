/**
 * Vercel AI SDK tool enforcement.
 *
 * No Vercel package import is required: wrap any `tool()`-like object exposing
 * `execute(input, options)` (AI SDK v4/v5 tool sets). Every tool execution is
 * evaluated by CXP before the handler can run; denied calls throw
 * `CxpAdapterDeniedError` and the handler is never invoked.
 */
import {
  assertKnownAdapterOptions,
  contextRpcId,
  createAdapterGate,
  createToolWrapper,
  parseToolInput,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export interface VercelAIToolLike {
  readonly name?: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
  readonly parameters?: unknown;
  execute?(input: unknown, options?: unknown): unknown | Promise<unknown>;
  [key: string]: unknown;
}

export interface VercelAIToolCallOptions {
  readonly toolCallId?: string | number;
  readonly tool_call_id?: string | number;
  readonly [key: string]: unknown;
}

const VERCEL_RPC_ID_KEYS = ["toolCallId", "tool_call_id"] as const;

/**
 * Wraps a Vercel AI SDK tool so every `execute` call is evaluated by CXP before
 * the handler runs. Denied calls throw `CxpAdapterDeniedError`. Tools without an
 * `execute` have no server-side execution to gate and are returned unchanged.
 */
export function wrapVercelAITool<T extends VercelAIToolLike>(
  tool: T,
  options: AdapterGateOptions & { readonly toolName?: string },
  existingGate?: AdapterGateContext
): T {
  const { toolName: _explicitName, ...gateOptions } = options as AdapterGateOptions & {
    readonly toolName?: string;
  };
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  if (typeof tool.execute !== "function") {
    return tool;
  }
  const wrapper = createToolWrapper({
    toolName:
      options.toolName ??
      (typeof tool.name === "string" && tool.name.length > 0 ? tool.name : "unknown_tool"),
    options,
    ...(existingGate !== undefined ? { existingGate } : {}),
    extractor: {
      extract: (input, callOptions) => ({
        args: parseToolInput(input),
        rpcId: contextRpcId(callOptions, VERCEL_RPC_ID_KEYS),
      }),
    },
  });
  const { toolName: name } = wrapper;
  const originalExecute = tool.execute;

  const wrapped = Object.create(Object.getPrototypeOf(tool)) as VercelAIToolLike;
  Object.assign(wrapped, tool, {
    name,
    execute: async (input: unknown, callOptions?: unknown) => {
      await wrapper.enforce(input, callOptions);
      return originalExecute.call(tool, input, callOptions);
    },
  });
  return wrapped as T;
}

/**
 * Wraps a Vercel AI SDK tool set (record or array). All tools share one gate so
 * spend/velocity windows and the 5-second kill switch apply across the set.
 */
export function wrapVercelAITools(
  tools: readonly VercelAIToolLike[],
  options: AdapterGateOptions
): VercelAIToolLike[];
export function wrapVercelAITools(
  tools: Readonly<Record<string, VercelAIToolLike>>,
  options: AdapterGateOptions
): Record<string, VercelAIToolLike>;
export function wrapVercelAITools(
  tools: readonly VercelAIToolLike[] | Readonly<Record<string, VercelAIToolLike>>,
  options: AdapterGateOptions
): VercelAIToolLike[] | Record<string, VercelAIToolLike> {
  const gate = createAdapterGate(options);
  if (Array.isArray(tools)) {
    return tools.map((tool, index) =>
      wrapVercelAITool(tool, { ...options, toolName: tool.name ?? `tool_${index}` }, gate)
    );
  }
  const out: Record<string, VercelAIToolLike> = {};
  for (const [name, tool] of Object.entries(tools)) {
    out[name] = wrapVercelAITool(tool, { ...options, toolName: name }, gate);
  }
  return out;
}

/** Convenience alias matching the quickstart wedge: `cxpTools({ pay }, options)`. */
export const cxpTools = wrapVercelAITools;
