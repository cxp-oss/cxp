/**
 * Native MCP middleware and server-side protection.
 *
 * Covers three integration surfaces without importing any MCP SDK:
 *  - raw JSON-RPC 2.0 servers via `createMcpGateMiddleware`
 *  - MCP SDK `setRequestHandler(CallToolRequestSchema, ...)` via `protectMcpToolHandler`
 *  - in-process MCP tool registries / servers via `protectMcpServer`
 */
import {
  type ExecutionMandate,
  type GateEvaluationResult,
} from "../../gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  buildSignedMcpToolCall,
  createAdapterGate,
  CxpAdapterDeniedError,
  extractMcpMandate,
  isDenied,
  stripMcpMandate,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";
import type { ClaudeToolBinding, ClaudeToolDefinition } from "./claude.ts";

export type { AdapterGateOptions, AdapterGateContext };

export interface McpInterceptResult {
  readonly action: "forward" | "deny" | "passthrough";
  /** Sanitized message to forward (mandate removed). Present on forward/passthrough. */
  readonly message?: Record<string, unknown>;
  /** JSON-RPC error response when denied. */
  readonly response?: Record<string, unknown>;
  readonly result?: GateEvaluationResult;
}

export interface McpGateMiddleware {
  readonly gate: AdapterGateContext;
  intercept(message: unknown): Promise<McpInterceptResult>;
  handle(
    message: unknown,
    next: (message: Record<string, unknown>) => Promise<unknown> | unknown
  ): Promise<unknown>;
  wrap(
    next: (message: Record<string, unknown>) => Promise<unknown> | unknown
  ): (message: unknown) => Promise<unknown>;
}

function denyResponse(
  id: string | number | null | undefined,
  result: GateEvaluationResult
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: {
      code: -32003,
      message: `CXP Gate DENY: ${result.reason}`,
      data: {
        decision: "DENY",
        reason: result.reason,
        receipt_sha256: result.receiptSha256,
        receipt: result.receipt,
      },
    },
  };
}

export function createMcpGateMiddleware(
  options: AdapterGateOptions,
  existingGate?: AdapterGateContext
): McpGateMiddleware {
  const gate = existingGate ?? createAdapterGate(options);
  const requireMandate = options.requireMandate ?? true;

  async function intercept(message: unknown): Promise<McpInterceptResult> {
    if (Array.isArray(message)) {
      const result = await gate.evaluateRejected({ tool: "jsonrpc_batch" }, "jsonrpc_batch_not_supported");
      return { action: "deny", response: denyResponse(null, result), result };
    }
    if (message === null || typeof message !== "object") {
      const result = await gate.evaluateRejected({ tool: "invalid_jsonrpc" }, "invalid_jsonrpc");
      return { action: "deny", response: denyResponse(null, result), result };
    }
    const msg = message as Record<string, unknown>;
    if (msg.jsonrpc !== "2.0" || msg.method !== "tools/call") {
      if (gate.mode === "lockdown") {
        const result = await gate.evaluateRejected(msg, "lockdown_mode");
        return {
          action: "deny",
          response: denyResponse(
            "id" in msg ? (msg.id as string | number | null | undefined) : undefined,
            result
          ),
          result,
        };
      }
      return { action: "passthrough", message: msg };
    }
    const id = "id" in msg ? (msg.id as string | number | null | undefined) : undefined;
    const incomingMandate = extractMcpMandate(msg);
    const clean = stripMcpMandate(msg);
    const result =
      incomingMandate === undefined && requireMandate
        ? await gate.evaluateMissingMandate(clean)
        : await gate.evaluate(clean, incomingMandate);
    if (isDenied(result)) {
      return {
        action: "deny",
        response: denyResponse(id, result),
        result,
      };
    }
    return { action: "forward", message: clean, result };
  }

  async function handle(
    message: unknown,
    next: (message: Record<string, unknown>) => Promise<unknown> | unknown
  ): Promise<unknown> {
    const intercepted = await intercept(message);
    if (intercepted.action === "deny") return intercepted.response;
    if (intercepted.action === "passthrough") {
      return next(intercepted.message ?? (message as Record<string, unknown>));
    }
    return next(intercepted.message!);
  }

  return {
    gate,
    intercept,
    handle,
    wrap(next) {
      return (message) => handle(message, next);
    },
  };
}

export interface McpToolCallRequest {
  readonly params?: {
    readonly name?: string;
    readonly arguments?: Record<string, unknown>;
    readonly _meta?: Record<string, unknown>;
  };
}

export interface McpToolResultLike {
  readonly content?: unknown;
  readonly isError?: boolean;
  readonly structuredContent?: unknown;
  readonly [key: string]: unknown;
}

export type McpToolHandler<TResult = McpToolResultLike, TExtra = unknown> = (
  request: McpToolCallRequest,
  extra: TExtra
) => TResult | Promise<TResult>;

/**
 * Wraps a single MCP SDK tool handler
 * (`server.setRequestHandler(CallToolRequestSchema, protectMcpToolHandler(handler, options))`).
 */
export function protectMcpToolHandler<TResult extends McpToolResultLike = McpToolResultLike, TExtra = unknown>(
  handler: McpToolHandler<TResult, TExtra>,
  options: AdapterGateOptions
): (request: McpToolCallRequest, extra: TExtra) => Promise<TResult | McpToolResultLike> {
  const gate = createAdapterGate(options);
  const requireMandate = options.requireMandate ?? true;
  return async (request, extra) => {
    const name = typeof request.params?.name === "string" ? request.params.name : "unknown_tool";
    const args =
      request.params?.arguments && typeof request.params.arguments === "object"
        ? request.params.arguments
        : {};
    // Deterministic envelope shape: signed mandates built with `rpcId: "mcp_tool_call"`
    // (or the default when no incoming mandate is present) match this reconstruction.
    const rawMandate = request.params?._meta?.cxp_mandate;
    const incomingMandate =
      rawMandate !== null && typeof rawMandate === "object"
        ? (rawMandate as ExecutionMandate)
        : undefined;
    const cleanPayload = buildMcpToolCallPayload(name, args, { rpcId: "mcp_tool_call" });
    const result =
      incomingMandate === undefined && requireMandate
        ? await gate.evaluateMissingMandate(cleanPayload)
        : await gate.evaluate(cleanPayload, incomingMandate);
    if (isDenied(result)) {
      const body = {
        decision: "DENY",
        reason: result.reason,
        receipt_sha256: result.receiptSha256,
        receipt: result.receipt,
      };
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(body) }],
        structuredContent: body,
      };
    }
    const cleanRequest: McpToolCallRequest = {
      ...request,
      params: {
        ...request.params,
        ...(request.params?._meta
          ? {
              _meta: Object.fromEntries(
                Object.entries(request.params._meta).filter(([k]) => k !== "cxp_mandate")
              ),
            }
          : {}),
      },
    };
    return handler(cleanRequest, extra);
  };
}

export type McpToolHandlers = Readonly<Record<string, (args: Record<string, unknown>) => unknown>>;

export interface ProtectedMcpServer {
  readonly gate: AdapterGateContext;
  readonly middleware: McpGateMiddleware;
  /** Execute a named tool through CXP; throws no error, returns an `isError` tool result on DENY. */
  callTool(
    name: string,
    args: Record<string, unknown>,
    options?: { mandate?: ExecutionMandate; rpcId?: string | number }
  ): Promise<McpToolResultLike>;
  /** Guarded copies of every registered tool handler. */
  readonly tools: Readonly<Record<string, (args: Record<string, unknown>) => Promise<McpToolResultLike>>>;
}

/**
 * Protects an in-process MCP server's tool registry. Every call is evaluated
 * through CXP before the underlying handler can run.
 */
export function protectMcpServer(
  handlers: McpToolHandlers,
  options: AdapterGateOptions
): ProtectedMcpServer {
  const gate = createAdapterGate(options);
  const requireMandate = options.requireMandate ?? true;
  const tools: Record<string, (args: Record<string, unknown>) => Promise<McpToolResultLike>> = {};

  async function callTool(
    name: string,
    args: Record<string, unknown>,
    callOptions: { mandate?: ExecutionMandate; rpcId?: string | number } = {}
  ): Promise<McpToolResultLike> {
    const handler = handlers[name];
    const payload = buildMcpToolCallPayload(name, args, {
      rpcId: callOptions.rpcId ?? `mcp_${Date.now().toString(36)}`,
    });
    const incomingMandate = callOptions.mandate;
    const result =
      incomingMandate === undefined && requireMandate
        ? await gate.evaluateMissingMandate(payload)
        : await gate.evaluate(payload, incomingMandate);
    if (isDenied(result)) {
      const body = {
        decision: "DENY",
        reason: result.reason,
        receipt_sha256: result.receiptSha256,
        receipt: result.receipt,
      };
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(body) }],
        structuredContent: body,
      };
    }
    if (typeof handler !== "function") {
      return {
        isError: true,
        content: [{ type: "text", text: `unknown_tool:${name}` }],
      };
    }
    const value = await handler(args);
    return value !== null && typeof value === "object" && "content" in (value as object)
      ? (value as McpToolResultLike)
      : { content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value) }] };
  }

  for (const name of Object.keys(handlers)) {
    tools[name] = (args) => callTool(name, args);
  }

  return {
    gate,
    middleware: createMcpGateMiddleware(options, gate),
    callTool,
    tools,
  };
}

/**
 * Minimal duck-typed JSON-RPC transport to an MCP server. Accepts any client
 * exposing `request(message)` that resolves to a JSON-RPC response envelope.
 */
export interface McpRpcClient {
  request(message: Record<string, unknown>): Promise<Record<string, unknown>> | Record<string, unknown>;
}

export interface ClaudeMcpBridgeOptions extends AdapterGateOptions {
  readonly client: McpRpcClient;
  readonly rpcIdPrefix?: string;
}

export interface ClaudeMcpBridge {
  readonly gate: AdapterGateContext;
  /** Signs a mandate over the exact MCP `tools/call` payload and sends it over the transport. */
  callTool(
    name: string,
    args: Record<string, unknown>,
    options?: { rpcId?: string | number }
  ): Promise<unknown>;
  /** Discovers MCP tools (`tools/list`) and maps them to Claude tool definitions. */
  listTools(options?: { rpcId?: string | number }): Promise<readonly ClaudeToolDefinition[]>;
  /** Discovers MCP tools and returns Claude tool bindings that execute through CXP. */
  claudeTools(options?: { rpcId?: string | number }): Promise<readonly ClaudeToolBinding[]>;
}

/**
 * Bridges Claude's Messages API tool-use loop to an MCP server. Every outgoing
 * `tools/call` carries a signed CXP mandate bound to the exact call payload, so
 * the server-side `@cxp-js/adapters/mcp` middleware enforces and receipts it.
 */
export function createClaudeMcpBridge(options: ClaudeMcpBridgeOptions): ClaudeMcpBridge {
  const { client, rpcIdPrefix = "claude_mcp", ...gateOptions } = options;
  const gate = createAdapterGate(gateOptions);
  let counter = 0;
  const nextRpcId = () => `${rpcIdPrefix}_${Date.now().toString(36)}_${++counter}`;

  async function rpc(message: Record<string, unknown>): Promise<Record<string, unknown>> {
    return await client.request(message);
  }

  async function callTool(
    name: string,
    args: Record<string, unknown>,
    callOptions: { rpcId?: string | number } = {}
  ): Promise<unknown> {
    const signed = buildSignedMcpToolCall(gate, name, args, {
      rpcId: callOptions.rpcId ?? nextRpcId(),
    });
    const response = await rpc(signed.payload);
    if (response && typeof response === "object" && "error" in response) {
      const error = (response as Record<string, unknown>).error as Record<string, unknown> | undefined;
      const data = error?.data as Record<string, unknown> | undefined;
      if (data && data.decision === "DENY") {
        throw new CxpAdapterDeniedError({
          decision: "DENY",
          allowed: false,
          reason: typeof data.reason === "string" ? data.reason : "mcp_denied",
          receipt: data.receipt,
          receiptSha256: typeof data.receipt_sha256 === "string" ? data.receipt_sha256 : "",
        } as GateEvaluationResult);
      }
      throw new Error(
        `mcp_rpc_error:${typeof error?.message === "string" ? error.message : "unknown"}`
      );
    }
    return (response as Record<string, unknown>).result;
  }

  async function listTools(
    listOptions: { rpcId?: string | number } = {}
  ): Promise<readonly ClaudeToolDefinition[]> {
    const response = await rpc({
      jsonrpc: "2.0",
      id: listOptions.rpcId ?? nextRpcId(),
      method: "tools/list",
      params: {},
    });
    if (response && typeof response === "object" && "error" in response) {
      throw new Error(`mcp_tools_list_failed:${JSON.stringify(response.error)}`);
    }
    const result = (response as Record<string, unknown>).result as Record<string, unknown> | undefined;
    const tools = result?.tools;
    if (!Array.isArray(tools)) {
      throw new Error("mcp_tools_list_invalid_response");
    }
    const defs: ClaudeToolDefinition[] = [];
    for (const tool of tools) {
      if (!tool || typeof tool !== "object") continue;
      const entry = tool as Record<string, unknown>;
      if (typeof entry.name !== "string" || entry.name.length === 0) continue;
      const schema =
        entry.inputSchema && typeof entry.inputSchema === "object"
          ? (entry.inputSchema as Record<string, unknown>)
          : { type: "object" };
      defs.push({
        name: entry.name,
        ...(typeof entry.description === "string" ? { description: entry.description } : {}),
        input_schema: schema,
      });
    }
    return defs;
  }

  async function claudeTools(
    toolsOptions: { rpcId?: string | number } = {}
  ): Promise<readonly ClaudeToolBinding[]> {
    const defs = await listTools(toolsOptions);
    return defs.map((def) => ({
      ...def,
      execute: (input: Record<string, unknown>) => callTool(def.name, input),
    }));
  }

  return { gate, callTool, listTools, claudeTools };
}
