/**
 * @cxp-js/adapters/proxy — CXP transport-gate adapter.
 *
 * Enforces CXP Execution Mandates at the HTTP wire, outside any agent framework:
 *  - `createCxpProxyServer` — inbound reverse proxy generalizing the MCP gate proxy
 *    to arbitrary JSON/OpenAPI sinks (payments, DB HTTP, cloud REST, webhooks).
 *  - `createCxpFetchAgent` — outbound `fetch` interceptor that gates every call from
 *    any SDK (Stripe, AWS, DB, kubectl proxy) before it leaves the process.
 *  - `resolveDetachedMandate` — compact `X-CXP-Mandate-SHA256` header resolution with
 *    RFC 8785 digest re-computation (CXP-001 §3.2: hybrid signatures never ride headers).
 *
 * Zero third-party runtime dependencies: `node:http`, `node:crypto`, global `fetch`.
 */
import { Buffer } from "node:buffer";
import { createHash, timingSafeEqual } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { canonicalizeJson, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import {
  CXP_VERSION,
  type ArgumentPredicate,
  type ExecutionMandate,
  type GateEvaluationResult,
  type GateMode,
  type MonetaryExtractorContract,
  type ToolPolicyContract,
} from "../../gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  extractMcpMandate,
  formatDenial,
  isDenied,
  stripMcpMandate,
  type AdapterGateContext,
  type AdapterGateOptions,
  type CxpDenialBody,
} from "./internal.ts";
import type { GuardToolPolicy } from "./guard.ts";

export type ProxyMode = GateMode;
export type ProxyRouteKind = "mcp" | "openapi" | "raw-json" | "passthrough";
export type MandateLocation = "header-sha256" | "inline-meta" | "body-envelope";

export const CXP_PROXY_ENDPOINTS = {
  healthz: "/healthz",
  blastRadius: "/_cxp/blast-radius",
  inferredPolicies: "/_cxp/inferred-policies",
} as const;

/** Deterministic JSON-RPC id used when reconstructing a proxy route payload. */
export const CXP_PROXY_CALL_RPC_ID = "cxp_proxy_call";

export interface ProxyRoute {
  /** Deterministic prefix or exact path (no regex). Must start with "/". */
  readonly path: string;
  readonly kind: ProxyRouteKind;
  /** Tool name used for policy lookup and receipts (defaults to the path). */
  readonly tool?: string;
  /** Per-route static policy (maxAmountUsd / allowSql / roles). */
  readonly policy?: GuardToolPolicy;
  /** Full contract (requiredArgs, monetary, predicates, customEvaluator). */
  readonly contract?: ToolPolicyContract;
  /** Explicit gated methods. Default: POST, PUT, PATCH, DELETE. */
  readonly methods?: readonly ("GET" | "POST" | "PUT" | "PATCH" | "DELETE")[];
  /** Set false to forward unsigned calls on this route without gating (default true). */
  readonly failClosed?: boolean;
  readonly mandateLocation?: MandateLocation;
}

export interface ProxyGateOptions extends AdapterGateOptions {
  readonly mode?: ProxyMode;
  readonly upstreamUrl: string;
  readonly routes: readonly ProxyRoute[];
  readonly mandateLocation?: MandateLocation;
  /** Max request/response bytes; fail-closed above. Default 1 MiB. */
  readonly maxBodyBytes?: number;
  readonly resolveMandate?: (
    sha256: string
  ) => Promise<ExecutionMandate | undefined> | ExecutionMandate | undefined;
}

export interface ProxyDecision {
  readonly path: string;
  readonly method: string;
  readonly decision: "ALLOW" | "DENY" | "AUDIT_ONLY";
  readonly reason?: string;
  readonly receiptSha256?: string;
}

export interface DetachedMandateResolution {
  readonly mandate?: ExecutionMandate;
  readonly sha256?: string;
  readonly reason?: string;
}

type HeaderBag = Record<string, string | string[] | undefined> | Headers;

function headerValue(headers: HeaderBag, name: string): string | undefined {
  if (typeof (headers as Headers).get === "function") {
    return (headers as Headers).get(name) ?? undefined;
  }
  const wanted = name.toLowerCase();
  const bag = headers as Record<string, string | string[] | undefined>;
  // Prefer an exact match first (tests may pass mixed-case objects alongside lowercase overrides).
  const exact = bag[name] ?? bag[wanted];
  if (Array.isArray(exact)) return exact[0];
  if (typeof exact === "string") return exact;
  for (const [key, value] of Object.entries(bag)) {
    if (key.toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) return value[0];
    if (typeof value === "string") return value;
  }
  return undefined;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Resolves a detached mandate from compact CXP headers. Verifies profile version,
 * re-computes the RFC 8785 digest, and asserts the SHA-256 header and principal
 * match before returning. Hybrid signature sets never travel in proxy headers.
 */
export async function resolveDetachedMandate(
  req: { readonly headers: HeaderBag },
  resolve?: ProxyGateOptions["resolveMandate"]
): Promise<DetachedMandateResolution> {
  const version = headerValue(req.headers, "x-cxp-version");
  if (version !== undefined && version !== CXP_VERSION) {
    return { reason: "profile_version_unsupported" };
  }
  const sha = headerValue(req.headers, "x-cxp-mandate-sha256");
  if (sha === undefined) {
    return { reason: "missing_cxp_mandate" };
  }
  if (typeof sha !== "string" || !/^[0-9a-fA-F]{64}$/.test(sha)) {
    return { reason: "invalid_mandate_sha256" };
  }
  const wanted = sha.toLowerCase();
  if (!resolve) return { reason: "mandate_resolver_unavailable" };
  let mandate: ExecutionMandate | undefined;
  try {
    mandate = await resolve(wanted);
  } catch {
    return { reason: "mandate_resolve_failed" };
  }
  if (!mandate || typeof mandate !== "object") {
    return { reason: "mandate_not_found", sha256: wanted };
  }
  let actual: string;
  try {
    actual = sha256Hex(canonicalizeToBytes(mandate));
  } catch {
    return { reason: "invalid_mandate" };
  }
  const actualBytes = Buffer.from(actual, "hex");
  const wantedBytes = Buffer.from(wanted, "hex");
  if (
    actualBytes.length !== wantedBytes.length ||
    !timingSafeEqual(actualBytes, wantedBytes)
  ) {
    return { reason: "mandate_sha256_mismatch", sha256: actual };
  }
  const principal = headerValue(req.headers, "x-cxp-principal");
  if (principal !== undefined && principal !== mandate.body?.executor_kid) {
    return { reason: "principal_mismatch" };
  }
  return { mandate, sha256: actual };
}

// ---------------------------------------------------------------------------
// Route policy / naming / matching helpers
// ---------------------------------------------------------------------------

export function defaultProxyToolName(route: Pick<ProxyRoute, "path" | "tool" | "contract">): string {
  if (typeof route.tool === "string" && route.tool.trim().length > 0) return route.tool.trim();
  if (typeof route.contract?.tool === "string" && route.contract.tool.trim().length > 0) {
    return route.contract.tool.trim();
  }
  const cleaned = route.path
    .replace(/^\/+/, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned.length > 0 ? cleaned : "unknown_tool";
}

function policyToContract(tool: string, cfg: GuardToolPolicy): ToolPolicyContract {
  const predicates: ArgumentPredicate[] = [];
  let monetary: MonetaryExtractorContract | undefined;
  if (cfg.maxAmountUsd !== undefined) {
    monetary = { path: "amount_usd", scale: 1 };
    predicates.push({ path: "amount_usd", op: "lte", value: cfg.maxAmountUsd });
  }
  if (cfg.allowSql === "read") {
    predicates.push({
      path: "sql",
      op: "not_regex",
      normalize: "sql",
      value:
        "\\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|COMMIT|ROLLBACK)\\b",
    });
    predicates.push({ path: "sql", op: "regex", normalize: "sql", value: "^(SELECT|WITH)\\b" });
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
  } else if (cfg.allowSql !== undefined && cfg.allowSql !== "ddl") {
    throw new Error(`Invalid CXP proxy allowSql mode for ${tool}: ${String(cfg.allowSql)}`);
  }
  if (cfg.roles !== undefined) {
    predicates.push({ path: "role", op: "in", value: [...cfg.roles] });
  }
  return {
    tool,
    ...(monetary !== undefined ? { monetary } : {}),
    ...(predicates.length > 0 ? { predicates } : {}),
  };
}

/** Builds the gate `toolPolicies` map implied by route contracts/policies. */
export function buildProxyToolPolicies(
  routes: readonly ProxyRoute[]
): Readonly<Record<string, ToolPolicyContract>> {
  const policies: Record<string, ToolPolicyContract> = {};
  for (const route of routes) {
    const tool = defaultProxyToolName(route);
    if (route.contract) {
      policies[tool] = { ...route.contract, tool };
    } else if (route.policy) {
      const converted = policyToContract(tool, route.policy);
      if (converted.monetary || converted.predicates) policies[tool] = converted;
    }
  }
  return policies;
}

const DEFAULT_GATED_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function methodGated(route: ProxyRoute, method: string): boolean {
  const upper = method.toUpperCase();
  if (route.methods) return route.methods.includes(upper as "GET" | "POST" | "PUT" | "PATCH" | "DELETE");
  return DEFAULT_GATED_METHODS.has(upper);
}

function routeMatches(routePath: string, pathname: string): boolean {
  if (pathname === routePath) return true;
  const base = routePath.endsWith("/") && routePath.length > 1 ? routePath.slice(0, -1) : routePath;
  return base.length > 1 && pathname.startsWith(base + "/");
}

function matchRoute(routes: readonly ProxyRoute[], pathname: string): ProxyRoute | undefined {
  let best: ProxyRoute | undefined;
  for (const route of routes) {
    if (!routeMatches(route.path, pathname)) continue;
    if (!best || route.path.length > best.path.length) best = route;
  }
  return best;
}

function isSafeRequestTarget(reqUrl: string): boolean {
  if (!reqUrl.startsWith("/")) return false;
  if (reqUrl.startsWith("//") || reqUrl.includes("@") || reqUrl.includes("\\")) return false;
  const lower = reqUrl.toLowerCase();
  if (
    lower.includes("..") ||
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c")
  ) {
    return false;
  }
  for (let i = 0; i < reqUrl.length; i++) {
    const code = reqUrl.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

async function readBoundedStream(
  stream: AsyncIterable<Uint8Array> | ReadableStream<Uint8Array> | null | undefined,
  maxBytes: number
): Promise<Buffer> {
  if (!stream) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let total = 0;
  const push = (value: Uint8Array) => {
    total += value.byteLength;
    if (total > maxBytes) {
      const err = new Error("payload_too_large");
      (err as Error & { code?: string }).code = "payload_too_large";
      throw err;
    }
    chunks.push(Buffer.from(value));
  };
  if (typeof (stream as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (stream as ReadableStream<Uint8Array>).getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value !== undefined) push(value);
      }
    } finally {
      reader.releaseLock();
    }
  } else {
    for await (const chunk of stream as AsyncIterable<Uint8Array>) {
      push(chunk);
    }
  }
  return Buffer.concat(chunks, total);
}

async function readBoundedResponseBytes(res: Response, maxBytes: number): Promise<Buffer> {
  return readBoundedStream(res.body, maxBytes);
}

function parseJsonStrict(text: string): unknown {
  // RFC 8785 canonicalize rejects invalid/ambiguous JSON before JSON.parse.
  canonicalizeJson(text);
  return JSON.parse(text);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const HOP_BY_HOP = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "accept-encoding",
]);

function forwardRequestHeaders(raw: IncomingMessage["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP.has(lower) || lower.startsWith("x-cxp-")) continue;
    if (typeof value === "string") out[key] = value;
    else if (Array.isArray(value)) out[key] = value.join(", ");
  }
  return out;
}

function denyBody(
  kind: ProxyRouteKind,
  result: GateEvaluationResult,
  rpcId: string | number | null | undefined
): CxpDenialBody | Record<string, unknown> {
  const data: CxpDenialBody = formatDenial(result);
  if (kind === "mcp") {
    return {
      jsonrpc: "2.0",
      id: rpcId ?? null,
      error: { code: -32003, message: `CXP Gate DENY: ${result.reason}`, data },
    };
  }
  return data;
}

// ---------------------------------------------------------------------------
// Inbound reverse proxy
// ---------------------------------------------------------------------------

export function createCxpProxyServer(options: ProxyGateOptions): Server {
  const {
    upstreamUrl,
    routes,
    mandateLocation: defaultMandateLocation,
    maxBodyBytes = 1024 * 1024,
    resolveMandate,
    ...gateRest
  } = options;
  const mode: ProxyMode = gateRest.mode ?? "enforce";
  const routePolicies = buildProxyToolPolicies(routes);
  const mergedPolicies = { ...(gateRest.toolPolicies ?? {}), ...routePolicies };
  const gate = createAdapterGate({
    ...gateRest,
    mode,
    ...(Object.keys(mergedPolicies).length > 0 ? { toolPolicies: mergedPolicies } : {}),
  });
  const upstreamBase = upstreamUrl.replace(/\/$/, "");

  function sendJson(
    res: ServerResponse,
    status: number,
    body: unknown,
    extraHeaders: Record<string, string> = {}
  ): void {
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...extraHeaders });
    res.end(JSON.stringify(body));
  }

  async function forward(
    req: IncomingMessage,
    res: ServerResponse,
    reqUrl: string,
    method: string,
    body: Buffer | null,
    extraHeaders: Record<string, string>
  ): Promise<void> {
    const headers = forwardRequestHeaders(req.headers);
    Object.assign(headers, extraHeaders);
    const canHaveBody = method !== "GET" && method !== "HEAD";
    if (body !== null && canHaveBody && headers["content-type"] === undefined) {
      headers["content-type"] = "application/json";
    }
    const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
      method,
      redirect: "error",
      headers,
      ...(body !== null && canHaveBody ? { body } : {}),
    });
    const upstreamBody = await readBoundedResponseBytes(upstreamRes, maxBodyBytes);
    const outHeaders: Record<string, string> = {
      "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
      ...extraHeaders,
    };
    const sid = upstreamRes.headers.get("mcp-session-id");
    if (sid) outHeaders["Mcp-Session-Id"] = sid;
    res.writeHead(upstreamRes.status, outHeaders);
    res.end(upstreamBody);
  }

  async function finish(
    req: IncomingMessage,
    res: ServerResponse,
    reqUrl: string,
    method: string,
    result: GateEvaluationResult,
    kind: ProxyRouteKind,
    rpcId: string | number | null | undefined,
    forwardBody: Buffer | null,
    principal: string
  ): Promise<void> {
    if (isDenied(result)) {
      sendJson(res, 403, denyBody(kind, result, rpcId), {
        "X-CXP-Decision": "DENY",
        "X-CXP-Reason": result.reason,
        "X-CXP-Receipt-SHA256": result.receiptSha256,
      });
      return;
    }
    const extraHeaders: Record<string, string> = {
      "X-CXP-Decision": result.decision,
      "X-CXP-Receipt-SHA256": result.receiptSha256,
      "X-CXP-Principal": principal,
      ...(result.decision === "AUDIT_ONLY" ? { "X-CXP-Audit-Would-Block": result.reason } : {}),
      ...(result.gracePeriodUsed ? { "X-CXP-Key-Status": "grace-period" } : {}),
    };
    await forward(req, res, reqUrl, method, forwardBody, extraHeaders);
  }

  return createServer(async (req, res) => {
    try {
      const reqUrl = req.url ?? "/";
      if (!isSafeRequestTarget(reqUrl)) {
        sendJson(res, 400, { error: "invalid_request_target" });
        return;
      }
      const url = new URL(reqUrl, "http://cxp-proxy.local");
      const pathname = url.pathname;
      const upstreamTarget = `${pathname}${url.search}`;
      const method = (req.method ?? "GET").toUpperCase();

      if (pathname === CXP_PROXY_ENDPOINTS.healthz && method === "GET") {
        sendJson(res, 200, {
          status: "ok",
          component: "cxp-adapters-proxy",
          mode,
          v: CXP_VERSION,
        });
        return;
      }
      if (mode === "lockdown") {
        const lockedRoute = matchRoute(routes, pathname);
        const lockedKind: ProxyRouteKind =
          lockedRoute?.kind === "mcp" ? "mcp" : (lockedRoute?.kind ?? "raw-json");
        const lockedTool = lockedRoute
          ? defaultProxyToolName(lockedRoute)
          : "proxy_passthrough";
        const payload = buildMcpToolCallPayload(lockedTool, {}, {
          rpcId: CXP_PROXY_CALL_RPC_ID,
        });
        const result = await gate.evaluateRejected(payload, "lockdown_mode");
        await finish(
          req,
          res,
          upstreamTarget,
          method,
          result,
          lockedKind,
          null,
          null,
          "unsigned_caller"
        );
        return;
      }
      if (pathname === CXP_PROXY_ENDPOINTS.blastRadius && method === "GET") {
        sendJson(res, 200, gate.blastRadius.report(mode));
        return;
      }
      if (pathname === CXP_PROXY_ENDPOINTS.inferredPolicies && method === "GET") {
        sendJson(res, 200, gate.blastRadius.getInferredPoliciesSnapshot());
        return;
      }

      const route = matchRoute(routes, pathname);
      if (!route) {
        if (mode === "audit") {
          const raw = method === "GET" || method === "HEAD" ? null : await readBoundedStream(req, maxBodyBytes);
          await forward(req, res, upstreamTarget, method, raw, { "X-CXP-Decision": "PASSTHROUGH" });
          return;
        }
        sendJson(res, 403, { decision: "DENY", reason: "route_not_registered" }, {
          "X-CXP-Decision": "DENY",
          "X-CXP-Reason": "route_not_registered",
        });
        return;
      }

      if (route.kind === "passthrough") {
        const raw = method === "GET" || method === "HEAD" ? null : await readBoundedStream(req, maxBodyBytes);
        await forward(req, res, upstreamTarget, method, raw, { "X-CXP-Decision": "PASSTHROUGH" });
        return;
      }

      if (!methodGated(route, method)) {
        if (mode === "lockdown" && route.kind === "mcp") {
          const result = await gate.evaluateRejected(
            buildMcpToolCallPayload("mcp_passthrough", {}, { rpcId: CXP_PROXY_CALL_RPC_ID }),
            "lockdown_mode"
          );
          await finish(req, res, upstreamTarget, method, result, "mcp", null, null, "unsigned_caller");
          return;
        }
        const raw = method === "GET" || method === "HEAD" ? null : await readBoundedStream(req, maxBodyBytes);
        await forward(req, res, upstreamTarget, method, raw, { "X-CXP-Decision": "PASSTHROUGH" });
        return;
      }

      let body: Buffer;
      try {
        body = await readBoundedStream(req, maxBodyBytes);
      } catch (err) {
        if ((err as { code?: string }).code === "payload_too_large") {
          sendJson(res, 413, { error: "payload_too_large" });
          return;
        }
        throw err;
      }

      if (route.kind === "mcp") {
        let parsed: unknown;
        try {
          parsed = parseJsonStrict(body.toString("utf8"));
        } catch {
          sendJson(res, 400, { error: "invalid_json" });
          return;
        }
        if (Array.isArray(parsed)) {
          const result = await gate.evaluateRejected(
            buildMcpToolCallPayload("jsonrpc_batch", {}, { rpcId: CXP_PROXY_CALL_RPC_ID }),
            "jsonrpc_batch_not_supported"
          );
          await finish(req, res, upstreamTarget, method, result, "mcp", null, body, "unsigned_caller");
          return;
        }
        if (!isPlainObject(parsed) || parsed.jsonrpc !== "2.0" || parsed.method !== "tools/call") {
          if (mode === "lockdown") {
            const payload = isPlainObject(parsed) ? parsed : { tool: "mcp_passthrough" };
            const result = await gate.evaluateRejected(payload, "lockdown_mode");
            const rpcId = isPlainObject(parsed) && (typeof parsed.id === "string" || typeof parsed.id === "number")
              ? (parsed.id as string | number)
              : null;
            await finish(req, res, upstreamTarget, method, result, "mcp", rpcId, body, "unsigned_caller");
            return;
          }
          await forward(req, res, upstreamTarget, method, body, { "X-CXP-Decision": "PASSTHROUGH" });
          return;
        }
        const msg = parsed;
        const rpcId =
          typeof msg.id === "string" || typeof msg.id === "number" ? (msg.id as string | number) : null;
        const incoming = extractMcpMandate(msg);
        const clean = stripMcpMandate(msg);
        const result =
          incoming === undefined
            ? await gate.evaluateMissingMandate(clean)
            : await gate.evaluate(clean, incoming);
        await finish(
          req,
          res,
          upstreamTarget,
          method,
          result,
          "mcp",
          rpcId,
          Buffer.from(JSON.stringify(clean), "utf8"),
          incoming?.body?.executor_kid ?? "unsigned_caller"
        );
        return;
      }

      // Generic JSON / OpenAPI route
      const location: MandateLocation = route.mandateLocation ?? defaultMandateLocation ?? "header-sha256";
      const tool = defaultProxyToolName(route);
      const bodyText = body.toString("utf8");
      const hasBody = bodyText.trim().length > 0;
      let parsed: unknown = {};
      let mandate: ExecutionMandate | undefined;
      let forwardBody: Buffer | null = hasBody ? body : null;
      let args: Record<string, unknown> = {};

      if (location === "body-envelope") {
        if (!hasBody) {
          sendJson(res, 400, { error: "invalid_json" });
          return;
        }
        try {
          parsed = parseJsonStrict(bodyText);
        } catch {
          sendJson(res, 400, { error: "invalid_json" });
          return;
        }
        if (!isPlainObject(parsed)) {
          sendJson(res, 400, { error: "invalid_envelope" });
          return;
        }
        const env = parsed;
        if (isPlainObject(env.cxp_mandate)) mandate = env.cxp_mandate as unknown as ExecutionMandate;
        if (env.payload !== undefined) {
          parsed = env.payload;
          forwardBody = Buffer.from(JSON.stringify(env.payload), "utf8");
        }
        args = isPlainObject(parsed) ? parsed : {};
      } else {
        if (hasBody) {
          try {
            parsed = parseJsonStrict(bodyText);
          } catch {
            sendJson(res, 400, { error: "invalid_json" });
            return;
          }
        }
        if (location === "inline-meta" && isPlainObject(parsed)) {
          const obj: Record<string, unknown> = { ...parsed };
          let stripped = false;
          const rawMeta = obj._meta;
          if (isPlainObject(rawMeta) && isPlainObject(rawMeta.cxp_mandate)) {
            mandate = rawMeta.cxp_mandate as unknown as ExecutionMandate;
            const restMeta: Record<string, unknown> = { ...rawMeta };
            delete restMeta.cxp_mandate;
            if (Object.keys(restMeta).length === 0) delete obj._meta;
            else obj._meta = restMeta;
            stripped = true;
          } else if (isPlainObject(obj.cxp_mandate)) {
            mandate = obj.cxp_mandate as unknown as ExecutionMandate;
            delete obj.cxp_mandate;
            stripped = true;
          }
          args = obj;
          if (stripped) forwardBody = Buffer.from(JSON.stringify(obj), "utf8");
        } else {
          args = isPlainObject(parsed) ? parsed : {};
        }
      }

      const payload = buildMcpToolCallPayload(tool, args, { rpcId: CXP_PROXY_CALL_RPC_ID });
      let result: GateEvaluationResult;
      if (location === "header-sha256") {
        const resolution = await resolveDetachedMandate({ headers: req.headers }, resolveMandate);
        if (mode === "lockdown") {
          result = await gate.evaluateRejected(payload, "lockdown_mode");
        } else if (resolution.mandate !== undefined) {
          mandate = resolution.mandate;
          result = await gate.evaluate(payload, resolution.mandate);
        } else if (resolution.reason === "missing_cxp_mandate" && route.failClosed === false) {
          await forward(req, res, upstreamTarget, method, forwardBody, { "X-CXP-Decision": "PASSTHROUGH" });
          return;
        } else if (resolution.reason === "missing_cxp_mandate") {
          result = await gate.evaluateMissingMandate(payload);
        } else {
          result = await gate.evaluateRejected(payload, resolution.reason ?? "missing_cxp_mandate");
        }
      } else if (mode === "lockdown") {
        result = await gate.evaluateRejected(payload, "lockdown_mode");
      } else if (mandate === undefined) {
        if (route.failClosed === false) {
          await forward(req, res, upstreamTarget, method, forwardBody, { "X-CXP-Decision": "PASSTHROUGH" });
          return;
        }
        result = await gate.evaluateMissingMandate(payload);
      } else {
        result = await gate.evaluate(payload, mandate);
      }
      await finish(
        req,
        res,
        upstreamTarget,
        method,
        result,
        route.kind,
        null,
        forwardBody,
        mandate?.body?.executor_kid ?? "unsigned_caller"
      );
    } catch (err) {
      if ((err as { code?: string }).code === "payload_too_large") {
        sendJson(res, 413, { error: "payload_too_large" });
        return;
      }
      sendJson(res, 500, { error: "gate_internal_error" });
    }
  });
}

// ---------------------------------------------------------------------------
// Outbound fetch interceptor (zero-dependency; wraps the global WHATWG fetch)
// ---------------------------------------------------------------------------

export interface CxpFetchAgentOptions {
  readonly routes?: readonly ProxyRoute[];
  readonly resolveMandate?: ProxyGateOptions["resolveMandate"];
  /** Mint an adapter mandate for unsigned outbound calls (default true). */
  readonly signUnsigned?: boolean;
  readonly maxBodyBytes?: number;
  readonly baseFetch?: typeof fetch;
  readonly onDecision?: (decision: ProxyDecision) => void;
}

export interface CxpFetchAgent {
  readonly gate: AdapterGateContext;
  readonly fetch: typeof fetch;
  /** Patch `target.fetch` (default `globalThis`) and return a restore function. */
  install(target?: { fetch: typeof fetch }): () => void;
  close(): Promise<void>;
}

export function createCxpFetchAgent(
  gate: AdapterGateContext,
  options: CxpFetchAgentOptions = {}
): CxpFetchAgent {
  const baseFetch = options.baseFetch ?? globalThis.fetch.bind(globalThis);
  const maxBodyBytes = options.maxBodyBytes ?? 1024 * 1024;
  const signUnsigned = options.signUnsigned !== false;
  const routes = options.routes ?? [];

  const gatedFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const path = url.pathname;
    const route = matchRoute(routes, path);
    const deny = (result: GateEvaluationResult): never => {
      options.onDecision?.({
        path,
        method: request.method,
        decision: "DENY",
        reason: result.reason,
        receiptSha256: result.receiptSha256,
      });
      throw new CxpAdapterDeniedError(result);
    };
    if (routes.length > 0 && !route) {
      const rejected = await gate.evaluateRejected(
        buildMcpToolCallPayload("proxy_passthrough", {}, { rpcId: CXP_PROXY_CALL_RPC_ID }),
        "route_not_registered"
      );
      deny(rejected);
    }
    if (route && route.kind === "passthrough") return baseFetch(request);
    if (route && !methodGated(route, request.method)) return baseFetch(request);

    const forwardReq = request.clone();
    let raw = Buffer.alloc(0);
    if (request.body !== null) {
      try {
        raw = await readBoundedStream(request.body, maxBodyBytes);
      } catch (err) {
        if ((err as { code?: string }).code === "payload_too_large") {
          throw new Error("cxp_proxy_payload_too_large");
        }
        throw err;
      }
    }
    const tool = route ? defaultProxyToolName(route) : defaultProxyToolName({ path });
    const contentType = request.headers.get("content-type") ?? "";
    let parsed: unknown = {};
    if (raw.length > 0) {
      const isJson = contentType.length === 0 || contentType.toLowerCase().includes("json");
      if (!isJson) {
        const rejected = await gate.evaluateRejected(
          buildMcpToolCallPayload(tool, {}, { rpcId: CXP_PROXY_CALL_RPC_ID }),
          "unsupported_content_type"
        );
        deny(rejected);
      }
      try {
        parsed = parseJsonStrict(raw.toString("utf8"));
      } catch {
        const rejected = await gate.evaluateRejected(
          buildMcpToolCallPayload(tool, {}, { rpcId: CXP_PROXY_CALL_RPC_ID }),
          "invalid_json"
        );
        deny(rejected);
      }
    }
    const args = isPlainObject(parsed) ? parsed : {};
    const payload = buildMcpToolCallPayload(tool, args, { rpcId: CXP_PROXY_CALL_RPC_ID });

    let result: GateEvaluationResult;
    const shaHeader = request.headers.get("x-cxp-mandate-sha256");
    if (shaHeader !== null) {
      if (options.resolveMandate === undefined) {
        result = await gate.evaluateRejected(payload, "mandate_resolver_unavailable");
      } else {
        const resolution = await resolveDetachedMandate(
          { headers: request.headers },
          options.resolveMandate
        );
        if (resolution.mandate !== undefined) {
          result = await gate.evaluate(payload, resolution.mandate);
        } else if (resolution.reason === "missing_cxp_mandate") {
          result = signUnsigned ? await gate.evaluate(payload) : await gate.evaluateMissingMandate(payload);
        } else {
          result = await gate.evaluateRejected(payload, resolution.reason ?? "missing_cxp_mandate");
        }
      }
    } else if (signUnsigned) {
      result = await gate.evaluate(payload);
    } else {
      result = await gate.evaluateMissingMandate(payload);
    }
    if (isDenied(result)) {
      deny(result);
    }
    options.onDecision?.({
      path,
      method: request.method,
      decision: result.decision,
      reason: result.reason,
      receiptSha256: result.receiptSha256,
    });
    return baseFetch(forwardReq);
  }) as typeof fetch;

  return {
    gate,
    fetch: gatedFetch,
    install(target = globalThis as unknown as { fetch: typeof fetch }) {
      const original = target.fetch;
      target.fetch = gatedFetch;
      return () => {
        if (target.fetch === gatedFetch) target.fetch = original;
      };
    },
    async close() {},
  };
}
