/**
 * @cxp-js/adapters — first-class zero-dependency CXP enforcement adapters.
 *
 * Subpath imports are preferred (`@cxp-js/adapters/mcp`, `/claude`,
 * `/langgraph`, `/handoff`); this entrypoint re-exports them all.
 */
export {
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  buildMcpToolCallPayload,
  buildSignedMcpToolCall,
  extractMcpMandate,
  stripMcpMandate,
  generateKeyPair,
  type AdapterGateOptions,
  type AdapterGateContext,
  type McpToolCallPayloadOptions,
} from "./internal.ts";

export {
  createMcpGateMiddleware,
  protectMcpToolHandler,
  createClaudeMcpBridge,
  type McpInterceptResult,
  type McpGateMiddleware,
  type McpToolCallRequest,
  type McpToolResultLike,
  type McpToolHandler,
  type McpToolHandlers,
  type ProtectedMcpServer,
  type McpRpcClient,
  type ClaudeMcpBridgeOptions,
  type ClaudeMcpBridge,
} from "./mcp.ts";

export {
  protectMcpServer,
  resolveStores,
  type StoreDsn,
  type PqMode,
  type GuardToolPolicy,
  type GuardOptions,
  type GuardToolResult,
  type GuardMerkleBatch,
  type GuardAttenuationOptions,
  type GuardProtectedMcpServer,
} from "./guard.ts";

export {
  createClaudeToolLoop,
  protectClaudeToolLoop,
  type ClaudeToolDefinition,
  type ClaudeToolBinding,
  type ClaudeContentBlock,
  type ClaudeMessage,
  type ClaudeMessagesResponse,
  type ClaudeMessagesClient,
  type ClaudeToolLoopOptions,
  type ClaudeToolDecision,
  type ClaudeToolLoopResult,
} from "./claude.ts";

export {
  wrapLangGraphTool,
  wrapLangGraphTools,
  createLangGraphToolNode,
  type LangChainToolLike,
  type LangGraphTool,
  type LangGraphToolCall,
  type LangGraphMessage,
  type LangGraphState,
  type LangGraphToolNode,
} from "./langgraph.ts";

export {
  attenuateSubAgentHandoff,
  verifySubAgentHandoff,
  type SubAgentHandoffInput,
  type SubAgentHandoffResult,
  type HandoffVerificationResult,
} from "./handoff.ts";
