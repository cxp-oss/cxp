/**
 * LangGraph / LangChain tool enforcement and drop-in tool node.
 *
 * No framework import is required: pass a function, a StructuredTool-like
 * object exposing `invoke`, or a map/array of either. Every invocation is gated
 * and denied calls throw `CxpAdapterDeniedError` without running the tool.
 */
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export interface LangChainToolLike {
  readonly name?: string;
  readonly description?: string;
  invoke(input: unknown, config?: unknown): unknown | Promise<unknown>;
  call?(input: unknown, config?: unknown): unknown | Promise<unknown>;
  [key: string]: unknown;
}

export type LangGraphTool = ((input: unknown, ...rest: unknown[]) => unknown) | LangChainToolLike;

function toolName(tool: LangGraphTool, fallback: string): string {
  if (typeof tool === "function") {
    return (tool as { name?: string }).name ?? fallback;
  }
  return tool.name ?? fallback;
}

function isPlainArgObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeInput(input: unknown, rest: unknown[]): Record<string, unknown> {
  if (isPlainArgObject(input)) {
    return { ...input };
  }
  if (rest.length > 0 && isPlainArgObject(rest[0])) {
    return { input, ...rest[0] };
  }
  return { input };
}

/**
 * Wraps a LangGraph/LangChain tool so every invocation is evaluated by CXP.
 */
export function wrapLangGraphTool<T extends LangGraphTool>(
  tool: T,
  options: AdapterGateOptions & { readonly toolName?: string },
  existingGate?: AdapterGateContext
): T {
  const { toolName: explicitName, ...gateOptions } = options as AdapterGateOptions & {
    readonly toolName?: string;
  };
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = existingGate ?? createAdapterGate(gateOptions);
  const name = explicitName ?? toolName(tool, "unknown_tool");

  const guarded = async (input: unknown, ...rest: unknown[]): Promise<unknown> => {
    const args = normalizeInput(input, rest);
    const payload = buildMcpToolCallPayload(name, args);
    const result = await gate.evaluate(payload);
    if (isDenied(result)) {
      throw new CxpAdapterDeniedError(result);
    }
    if (typeof tool === "function") {
      return tool(input, ...rest);
    }
    if (typeof tool.call === "function") {
      return tool.call(input, rest[0]);
    }
    return tool.invoke(input, rest[0]);
  };

  if (typeof tool === "function") {
    const wrapper = (input: unknown, ...rest: unknown[]) => guarded(input, ...rest);
    Object.defineProperties(wrapper, {
      name: { value: name, configurable: true },
      displayName: { value: name, configurable: true, writable: true },
    });
    return wrapper as unknown as T;
  }

  const wrapped = Object.create(Object.getPrototypeOf(tool)) as LangChainToolLike;
  Object.assign(wrapped, tool, {
    name,
    invoke: (input: unknown, config?: unknown) => guarded(input, config),
    call: (input: unknown, config?: unknown) => guarded(input, config),
  });
  return wrapped as T;
}

export function wrapLangGraphTools(
  tools: Readonly<Record<string, LangGraphTool>>,
  options: AdapterGateOptions
): Record<string, LangGraphTool>;
export function wrapLangGraphTools(
  tools: readonly LangGraphTool[],
  options: AdapterGateOptions
): LangGraphTool[];
export function wrapLangGraphTools(
  tools: Readonly<Record<string, LangGraphTool>> | readonly LangGraphTool[],
  options: AdapterGateOptions
): Record<string, LangGraphTool> | LangGraphTool[] {
  const gate = createAdapterGate(options);
  if (Array.isArray(tools)) {
    return tools.map((tool) => wrapLangGraphTool(tool, options, gate));
  }
  const out: Record<string, LangGraphTool> = {};
  for (const [name, tool] of Object.entries(tools)) {
    out[name] = wrapLangGraphTool(tool, { ...options, toolName: name }, gate);
  }
  return out;
}

export interface LangGraphToolCall {
  readonly id?: string;
  readonly name: string;
  readonly args?: Record<string, unknown>;
  readonly tool_call_id?: string;
}

export interface LangGraphMessage {
  readonly role?: string;
  readonly type?: string;
  readonly content?: unknown;
  readonly tool_calls?: readonly LangGraphToolCall[];
  readonly tool_call_id?: string;
  readonly name?: string;
  readonly [key: string]: unknown;
}

export interface LangGraphState {
  readonly messages?: readonly LangGraphMessage[];
  readonly [key: string]: unknown;
}

export interface LangGraphToolNode {
  (state: LangGraphState): Promise<{ messages: LangGraphMessage[] }>;
  invoke(state: LangGraphState): Promise<{ messages: LangGraphMessage[] }>;
}

/**
 * Creates a drop-in LangGraph tool node that enforces CXP on every tool call in
 * the last assistant message and returns tool messages (fail-closed text on DENY).
 */
export function createLangGraphToolNode(
  tools: readonly LangGraphTool[],
  options: AdapterGateOptions & { readonly toolNames?: readonly string[] }
): LangGraphToolNode {
  const { toolNames, ...gateOptions } = options as AdapterGateOptions & {
    readonly toolNames?: readonly string[];
  };
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = createAdapterGate(gateOptions);
  const toolMap = new Map<string, LangGraphTool>();
  tools.forEach((tool, index) => {
    const name = toolNames?.[index] ?? toolName(tool, `tool_${index}`);
    toolMap.set(name, tool);
  });

  const invoke = async (state: LangGraphState): Promise<{ messages: LangGraphMessage[] }> => {
    const messages = state.messages ?? [];
    let lastAssistant: LangGraphMessage | undefined;
    for (let i = messages.length - 1; i >= 0; i--) {
      const msg = messages[i]!;
      if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
        lastAssistant = msg;
        break;
      }
    }
    if (!lastAssistant?.tool_calls) return { messages: [] };

    const out: LangGraphMessage[] = [];
    for (const call of lastAssistant.tool_calls) {
      const args = call.args && typeof call.args === "object" ? call.args : {};
      const payload = buildMcpToolCallPayload(call.name, args, {
        rpcId: call.id ?? call.tool_call_id ?? `lg_${Date.now().toString(36)}`,
      });
      const result = await gate.evaluate(payload);
      if (isDenied(result)) {
        out.push({
          role: "tool",
          name: call.name,
          tool_call_id: call.id ?? call.tool_call_id ?? "",
          content: JSON.stringify({
            decision: result.decision,
            reason: result.reason,
            receipt_sha256: result.receiptSha256,
            receipt: result.receipt,
          }),
          status: "error",
        });
        continue;
      }
      const tool = toolMap.get(call.name);
      if (!tool) {
        out.push({
          role: "tool",
          name: call.name,
          tool_call_id: call.id ?? call.tool_call_id ?? "",
          content: JSON.stringify({ error: `unknown_tool:${call.name}` }),
          status: "error",
        });
        continue;
      }
      try {
        const value =
          typeof tool === "function"
            ? await tool(args)
            : typeof tool.call === "function"
              ? await tool.call(args)
              : await tool.invoke(args);
        out.push({
          role: "tool",
          name: call.name,
          tool_call_id: call.id ?? call.tool_call_id ?? "",
          content: typeof value === "string" ? value : JSON.stringify(value),
        });
      } catch (err) {
        out.push({
          role: "tool",
          name: call.name,
          tool_call_id: call.id ?? call.tool_call_id ?? "",
          content: err instanceof Error ? err.message : String(err),
          status: "error",
        });
      }
    }
    return { messages: out };
  };

  const node = invoke as LangGraphToolNode;
  node.invoke = invoke;
  return node;
}
