/**
 * @cxp-js/gate-store — distributed atomic nonce and spend-velocity stores for
 * `@cxp-js/gate` with zero third-party runtime dependencies.
 *
 * Both stores speak the database wire protocol directly over node:net/node:tls:
 *  - Redis (RESP): `createRedisStores({ url: "redis://..." })`
 *  - PostgreSQL (v3): `createPostgresStores({ connectionString: "postgres://..." })`
 *
 * Wire the returned `nonceStore` and `velocityTracker` into any gate server
 * (`createGateProxyServer`, `createUnifiedGatewayServer`, `processStdioMcpLine`)
 * or pass them to `evaluateGateAsync`.
 */
export * from "./redis.ts";
export * from "./postgres.ts";
export type {
  AsyncNonceStore,
  AsyncToolGateStore,
  AsyncVelocityTracker,
  ProofMarkOutcome,
  ReleaseOutcome,
  ReserveOutcome,
  ReserveRequest,
  VelocityCheckResult,
} from "../../gate/src/index.ts";
