/**
 * Claude (Anthropic Messages API) tool-use enforcement loop.
 *
 * Every `tool_use` block is evaluated through CXP before the corresponding
 * handler can execute. On DENY the handler is never called and a signed-receipt
 * `tool_result` with `is_error: true` is returned to Claude. Zero SDK imports:
 * any client exposing `messages.create(request)` works.
 */
import {
  type GateEvaluationResult,
} from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  formatDenial,
  isDenied,
  unknownToolBody,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export interface ClaudeToolDefinition {
  readonly name: string;
  readonly description?: string;
  readonly input_schema: Record<string, unknown>;
}

export interface ClaudeToolBinding extends ClaudeToolDefinition {
  execute(input: Record<string, unknown>): unknown | Promise<unknown>;
}

export interface ClaudeContentBlock {
  readonly type: string;
  readonly [key: string]: unknown;
}

export interface ClaudeMessage {
  readonly role: "user" | "assistant";
  readonly content: string | readonly ClaudeContentBlock[];
}

export interface ClaudeMessagesResponse {
  readonly id?: string;
  readonly type?: string;
  readonly role?: string;
  readonly model?: string;
  readonly content: readonly ClaudeContentBlock[];
  readonly stop_reason?: string | null;
  readonly [key: string]: unknown;
}

export interface ClaudeMessagesClient {
  readonly messages: {
    create(request: Record<string, unknown>): Promise<ClaudeMessagesResponse>;
  };
}

export interface ClaudeToolLoopOptions extends AdapterGateOptions {
  readonly client: ClaudeMessagesClient;
  readonly model: string;
  readonly maxTokens?: number;
  readonly system?: string;
  readonly messages?: readonly ClaudeMessage[];
  readonly prompt?: string;
  readonly tools: readonly ClaudeToolBinding[];
  /** Maximum model turns before stopping. Default: 8. */
  readonly maxTurns?: number;
  /** Extra request fields forwarded to `messages.create` (e.g. temperature). */
  readonly requestOptions?: Record<string, unknown>;
}

export interface ClaudeToolDecision {
  readonly toolUseId: string;
  readonly tool: string;
  readonly decision: GateEvaluationResult["decision"];
  readonly reason: string;
  readonly receiptSha256: string;
  readonly allowed: boolean;
}

export interface ClaudeToolLoopResult {
  readonly finalMessage: ClaudeMessagesResponse;
  readonly messages: ClaudeMessage[];
  readonly decisions: readonly ClaudeToolDecision[];
  readonly gate: AdapterGateContext;
}

function contentToText(value: unknown): string {
  if (typeof value === "string") return value;
  if (value !== null && typeof value === "object" && "content" in (value as object)) {
    return JSON.stringify((value as { content: unknown }).content);
  }
  return JSON.stringify(value ?? null);
}

/**
 * Runs a Claude tool-use loop with CXP enforcement at every tool invocation.
 * In `audit` mode denied calls are executed and marked AUDIT_ONLY; in `enforce`
 * and `lockdown` modes they are blocked fail-closed.
 */
export async function createClaudeToolLoop(
  options: ClaudeToolLoopOptions
): Promise<ClaudeToolLoopResult> {
  const {
    client,
    model,
    maxTokens,
    system,
    messages: initialMessages,
    prompt,
    tools,
    maxTurns: maxTurnsOption,
    requestOptions,
    ...gateOptions
  } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = createAdapterGate(gateOptions as AdapterGateOptions);
  const bindings = new Map(tools.map((t) => [t.name, t]));
  const toolDefs = tools.map(({ name, description, input_schema }) => ({
    name,
    ...(description !== undefined ? { description } : {}),
    input_schema,
  }));
  const messages: ClaudeMessage[] = [...(initialMessages ?? [])];
  if (prompt !== undefined) {
    messages.push({ role: "user", content: prompt });
  }
  if (messages.length === 0) {
    throw new Error("createClaudeToolLoop requires `prompt` or `messages`");
  }

  const decisions: ClaudeToolDecision[] = [];
  const maxTurns = maxTurnsOption ?? 8;
  let finalMessage: ClaudeMessagesResponse | undefined;

  for (let turn = 0; turn < maxTurns; turn++) {
    const response = await client.messages.create({
      model,
      max_tokens: maxTokens ?? 1024,
      ...(system !== undefined ? { system } : {}),
      messages,
      ...(toolDefs.length > 0 ? { tools: toolDefs } : {}),
      ...(requestOptions ?? {}),
    });
    const blocks = Array.isArray(response.content) ? response.content : [];
    messages.push({ role: "assistant", content: blocks });

    const toolUses = blocks.filter((b) => b.type === "tool_use");
    if (toolUses.length === 0) {
      finalMessage = response;
      break;
    }

    const results: ClaudeContentBlock[] = [];
    const seenToolUseIds = new Set<string>();
    for (const [index, block] of toolUses.entries()) {
      const rawId = typeof block.id === "string" && block.id.length > 0 ? block.id : undefined;
      const toolUseId =
        rawId !== undefined && !seenToolUseIds.has(rawId)
          ? rawId
          : `toolu_${turn}_${index}`;
      seenToolUseIds.add(toolUseId);
      const tool = typeof block.name === "string" ? block.name : "unknown_tool";
      const input =
        block.input !== null && typeof block.input === "object" && !Array.isArray(block.input)
          ? (block.input as Record<string, unknown>)
          : {};

      const payload = buildMcpToolCallPayload(tool, input, {
        rpcId: `claude_tool_call_${turn}_${index}`,
      });
      const evaluation = await gate.evaluate(payload);
      const allowed = !isDenied(evaluation);
      decisions.push({
        toolUseId,
        tool,
        decision: evaluation.decision,
        reason: evaluation.reason,
        receiptSha256: evaluation.receiptSha256,
        allowed,
      });

      if (!allowed) {
        results.push({
          type: "tool_result",
          tool_use_id: toolUseId,
          is_error: true,
          content: JSON.stringify(formatDenial(evaluation)),
        });
        continue;
      }

      const binding = bindings.get(tool);
      if (!binding) {
        results.push({
          type: "tool_result",
          tool_use_id: toolUseId,
          is_error: true,
          content: JSON.stringify(unknownToolBody(tool)),
        });
        continue;
      }
      try {
        const output = await binding.execute(input);
        results.push({
          type: "tool_result",
          tool_use_id: toolUseId,
          content: contentToText(output),
        });
      } catch (err) {
        results.push({
          type: "tool_result",
          tool_use_id: toolUseId,
          is_error: true,
          content: err instanceof Error ? err.message : String(err),
        });
      }
    }
    messages.push({ role: "user", content: results });
  }

  if (!finalMessage) {
    const last = await client.messages.create({
      model,
      max_tokens: maxTokens ?? 1024,
      ...(system !== undefined ? { system } : {}),
      messages,
      ...(requestOptions ?? {}),
    });
    finalMessage = last;
  }

  return { finalMessage, messages, decisions, gate };
}

/** Convenience alias matching the framework naming used across adapters. */
export const protectClaudeToolLoop = createClaudeToolLoop;
