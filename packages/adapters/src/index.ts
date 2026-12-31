/**
 * @cxp-js/adapters — first-class zero-dependency CXP enforcement adapters.
 *
 * Subpath imports are preferred (`@cxp-js/adapters/mcp`, `/claude`,
 * `/langgraph`, `/openai-agents`, `/vercel-ai`, `/proxy`, `/aws`, `/k8s`,
 * `/postgres`, `/stripe`, `/terraform`, `/handoff`, `/guard`); this entrypoint
 * re-exports them all.
 */
export {
  createAdapterGate,
  createToolWrapper,
  CxpAdapterDeniedError,
  isDenied,
  CXP_DEFAULT_RPC_ID_PREFIX,
  defaultMcpRpcId,
  buildMcpToolCallPayload,
  buildSignedMcpToolCall,
  CxpMandateSigner,
  extractMcpMandate,
  stripMcpMandate,
  generateKeyPair,
  formatDenial,
  unknownToolBody,
  normalizeToolCall,
  type AdapterGateOptions,
  type AdapterGateContext,
  type CxpDenialBody,
  type CxpMandateSignerOptions,
  type McpToolCallPayloadOptions,
  type ToolCallExtractor,
  type ToolWrapper,
  type CreateToolWrapperOptions,
  type DenialFormatter,
  type ReceiptEmitter,
  type GateMiddleware,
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

export {
  wrapOpenAIAgentsTool,
  wrapOpenAIAgentsTools,
  protectOpenAIAgentsHandoff,
  type OpenAIAgentsToolLike,
  type OpenAIAgentsHandoffLike,
  type OpenAIAgentsCallContext,
  type OpenAIAgentsHandoffOptions,
  type ProtectedOpenAIAgentsHandoff,
} from "./openai-agents.ts";

export {
  wrapVercelAITool,
  wrapVercelAITools,
  cxpTools,
  type VercelAIToolLike,
  type VercelAIToolCallOptions,
} from "./vercel-ai.ts";

export {
  parseKubernetesRequest,
  k8sResourceKey,
  CXP_K8S_CALL_RPC_ID,
  buildKubernetesPayload,
  evaluateKubernetesOperation,
  wrapKubernetesRequest,
  wrapKubernetesFetch,
  wrapKubernetesApi,
  type K8sVerb,
  type K8sOperation,
  type K8sRequestLike,
  type K8sAdapterOptions,
} from "./k8s.ts";

export {
  parseStripeRequest,
  parseStripeBody,
  stripeToolName,
  isFinancialStripeOperation,
  buildStripeMonetaryPolicy,
  buildStripePayload,
  evaluateStripeOperation,
  wrapStripeFetch,
  wrapStripeSink,
  CXP_STRIPE_CALL_RPC_ID,
  DEFAULT_STRIPE_TOOL_PREFIX,
  FINANCIAL_STRIPE_RESOURCES,
  FINANCIAL_STRIPE_ACTIONS,
  type StripeRequestLike,
  type StripeInitLike,
  type StripeOperation,
  type StripePayloadOptions,
  type StripeAdapterOptions,
} from "./stripe.ts";

export {
  buildPostgresToolPolicy,
  buildPostgresPayload,
  evaluatePostgresQuery,
  wrapPostgresQuery,
  wrapPostgresClient,
  CXP_POSTGRES_CALL_RPC_ID,
  DEFAULT_POSTGRES_TOOL,
  type PostgresSqlMode,
  type PostgresQueryCall,
  type PostgresQueryFn,
  type PostgresClientLike,
  type PostgresPayloadOptions,
  type PostgresAdapterOptions,
} from "./postgres.ts";

export {
  hashAwsMutation,
  parseAwsCall,
  buildAwsPayload,
  evaluateAwsOperation,
  wrapAwsRequest,
  wrapAwsSink,
  isAwsMutationOperation,
  CXP_AWS_CALL_RPC_ID,
  DEFAULT_AWS_TOOL_PREFIX,
  type AwsCall,
  type AwsCallInput,
  type AwsRunner,
  type AwsOperation,
  type AwsPayloadOptions,
  type AwsAdapterOptions,
} from "./aws.ts";

export {
  hashTerraformPlan,
  parseTerraformCli,
  buildTerraformPayload,
  evaluateTerraformOperation,
  wrapTerraformCli,
  wrapTerraformSubprocess,
  wrapTerraformSink,
  CXP_TERRAFORM_CALL_RPC_ID,
  DEFAULT_TERRAFORM_TOOL_PREFIX,
  TERRAFORM_VERBS,
  type TerraformVerb,
  type TerraformCall,
  type TerraformCallInput,
  type TerraformRunner,
  type TerraformOperation,
  type TerraformPayloadOptions,
  type TerraformAdapterOptions,
} from "./terraform.ts";

export {
  createCxpProxyServer,
  createCxpFetchAgent,
  resolveDetachedMandate,
  buildProxyToolPolicies,
  defaultProxyToolName,
  CXP_PROXY_ENDPOINTS,
  CXP_PROXY_CALL_RPC_ID,
  type ProxyMode,
  type ProxyRouteKind,
  type ProxyRoute,
  type ProxyGateOptions,
  type ProxyDecision,
  type MandateLocation,
  type DetachedMandateResolution,
  type CxpFetchAgentOptions,
  type CxpFetchAgent,
} from "./proxy.ts";
