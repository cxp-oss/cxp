#!/usr/bin/env node
/**
 * cxp-gate — CXP/1.0 AI-Agent Execution Gate CLI (Unified Gateway, Proxy, stdio, Auto-Policy Inference & Sidecar).
 *
 * Usage:
 *   npx -y @cxp-js/gate install [--out <dir>] [--tools a,b,c] [--envs staging,prod]
 *
 *   npx -y @cxp-js/gate protect --target http://127.0.0.1:3000 \
 *     [--port 8787] [--mode audit|enforce|lockdown] [--tools a,b,c] [--envs staging,prod]
 *
 *   npx -y @cxp-js/gate proxy \
 *     --upstream http://127.0.0.1:4000 --port 8787 --mode audit \
 *     [--principals https://cxp.dev/.well-known/cxp-principals.json] \
 *     [--policies policies.json] [--telemetry-url https://collector.example/ingest]
 *
 *   npx -y @cxp-js/gate gateway \
 *     --upstream http://127.0.0.1:4000 --port 8787 \
 *     [--tools db.execute_query,crm.export_contacts,stripe_refund] [--envs staging,prod-support] \
 *     [--max-usd 500] [--max-window-usd 1000] [--principals https://cxp.dev/.well-known/cxp-principals.json]
 *
 *   npx -y @cxp-js/gate init-policies \
 *     --from-tools ./mcp-tools-list.json [--out ./cxp-policies.json]
 *
 *   npx -y @cxp-js/gate sidecar \
 *     --upstream http://127.0.0.1:8787 --agent-key ./agent-key.json --grant ./human-grant.json --port 8786
 *
 *   npx -y @cxp-js/gate stdio \
 *     --mode audit [--principals principals.json] [--policies policies.json] [--report blast-radius.json] \
 *     -- npx -y @modelcontextprotocol/server-everything
 *
 *   npx -y @cxp-js/gate evaluate \
 *     --payload mcp-call.json --mandate mandate.json --principals principals.json \
 *     [--policies policies.json] [--mode enforce|audit]
 *
 * Exits 0 on ALLOW, 1 on DENY or invalid input.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { canonicalizeJson } from "../../canonicalize/src/index.ts";
import { generateKeyPair, type CxpPrivateKey, type CxpPublicKey } from "../../sign/src/index.ts";
import {
  AuditBlastRadiusTracker,
  createGateProxyServer,
  createSigningSidecarServer,
  createStdioMcpGateProxy,
  createUnifiedGatewayServer,
  evaluateGateAsync,
  inferToolPolicyContracts,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
  type DelegationGrant,
  type ExecutionMandate,
  type GateMode,
  type GateNonceStore,
  type GateVelocityTracker,
  type McpToolDefinition,
  type PrincipalDirectory,
  type ToolPolicyContract,
} from "../src/index.ts";

function loadJson<T>(filePath: string): T {
  const text = readFileSync(filePath, "utf8");
  canonicalizeJson(text);
  return JSON.parse(text) as T;
}

function loadPolicies(path?: string): Record<string, ToolPolicyContract> | undefined {
  if (!path) return undefined;
  return loadJson<Record<string, ToolPolicyContract>>(path);
}

const DEFAULT_TOOLS = ["db.execute_query", "crm.export_contacts", "stripe_refund", "issue_refund", "lookup_order"];
const DEFAULT_ENVS = ["staging", "prod-support", "default"];

function parseCsv(raw?: string): string[] | undefined {
  if (!raw) return undefined;
  return raw.split(",").map((s) => s.trim()).filter(Boolean);
}

function loadToolsCatalog(filePath: string): McpToolDefinition[] {
  const rawCatalog = loadJson<{ tools?: McpToolDefinition[]; result?: { tools?: McpToolDefinition[] } } | McpToolDefinition[]>(filePath);
  if (Array.isArray(rawCatalog)) return rawCatalog;
  if (Array.isArray(rawCatalog.tools)) return rawCatalog.tools;
  if (Array.isArray(rawCatalog.result?.tools)) return rawCatalog.result.tools;
  return [];
}

function resolveConfigPath(configPath: string | undefined, ref: string): string {
  if (ref.startsWith("http://") || ref.startsWith("https://") || ref.startsWith("/")) return ref;
  if (!configPath) return ref;
  return join(dirname(configPath), ref);
}

interface ProtectConfig {
  readonly mode?: GateMode;
  readonly defaultScope?: CapabilityScope;
  readonly principals?: string;
  readonly policies?: string;
  readonly redis_url?: string;
  readonly postgres_url?: string;
}

interface DistributedStoreBundle {
  readonly nonceStore: GateNonceStore;
  readonly velocityTracker: GateVelocityTracker;
  close(): Promise<void>;
}

async function loadDistributedStores(
  redisUrl?: string,
  postgresUrl?: string
): Promise<DistributedStoreBundle | undefined> {
  const redis = redisUrl ?? process.env.CXP_REDIS_URL;
  const postgres = postgresUrl ?? process.env.CXP_POSTGRES_URL;
  if (redis && postgres) {
    throw new Error("Specify only one of --redis-url or --postgres-url");
  }
  if (!redis && !postgres) return undefined;
  type GateStoreModule = typeof import("../../gate-store/src/index.ts");
  let mod: GateStoreModule;
  try {
    mod = (await import("../../gate-store/src/index.ts")) as GateStoreModule;
  } catch {
    try {
      mod = (await import("@cxp-js/gate-store")) as GateStoreModule;
    } catch {
      throw new Error(
        "Distributed stores require the @cxp-js/gate-store package. Install it with: npm install @cxp-js/gate-store"
      );
    }
  }
  if (redis) {
    const stores = mod.createRedisStores({ url: redis });
    return {
      nonceStore: stores.nonceStore,
      velocityTracker: stores.velocityTracker,
      close: () => stores.close(),
    };
  }
  const stores = mod.createPostgresStores({ connectionString: postgres });
  return {
    nonceStore: stores.nonceStore,
    velocityTracker: stores.velocityTracker,
    close: () => stores.close(),
  };
}

function loadOrCreateGateKey(keyPath?: string, defaultKid = "cxp_proxy_gate_01"): CxpPrivateKey {
  if (keyPath) {
    return loadJson<CxpPrivateKey>(keyPath);
  }
  const kp = generateKeyPair({ kid: defaultKid });
  return kp.privateKey;
}

/**
 * Supports either a local JSON file path or a live remote `/.well-known/cxp-principals.json` URL
 * with 5-second ETag caching (for 5-second kill-switch propagation).
 */
function createDirectoryLoader(source?: string): () => Promise<PrincipalDirectory> {
  if (!source) {
    const empty: PrincipalDirectory = {
      v: "1.0",
      issuer: "local-audit-shadow",
      updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      keys: [],
      circuit_breakers: [],
    };
    return async () => empty;
  }

  if (source.startsWith("http://") || source.startsWith("https://")) {
    let cachedDoc: PrincipalDirectory | null = null;
    let cachedEtag: string | null = null;
    let lastFetchMs = 0;
    const TTL_MS = 5_000;

    return async () => {
      const now = Date.now();
      if (cachedDoc && now - lastFetchMs < TTL_MS) {
        return cachedDoc;
      }
      const headers: Record<string, string> = {
        Accept: "application/cxp-principals+json, application/json",
      };
      if (cachedEtag) headers["If-None-Match"] = cachedEtag;
      const res = await fetch(source, { headers });
      if (res.status === 304 && cachedDoc) {
        lastFetchMs = now;
        return cachedDoc;
      }
      if (!res.ok) {
        if (cachedDoc) return cachedDoc;
        throw new Error(`Failed to fetch principals directory (${res.status}): ${source}`);
      }
      cachedDoc = (await res.json()) as PrincipalDirectory;
      cachedEtag = res.headers.get("etag");
      lastFetchMs = now;
      return cachedDoc;
    };
  }

  return async () => loadJson<PrincipalDirectory>(source);
}

function readPackageVersion(): string {
  for (const relative of ["../package.json", "../../package.json"]) {
    try {
      const parsed = JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8")) as {
        version?: unknown;
      };
      if (typeof parsed.version === "string" && parsed.version.length > 0) return parsed.version;
    } catch {
      // try the next layout (source bin/ vs built dist/bin/)
    }
  }
  throw new Error("Unable to read @cxp-js/gate version from package.json");
}

const VERSION = readPackageVersion();

async function main(): Promise<void> {
  const cmd = process.argv[2];
  if (cmd === "--version" || cmd === "-V" || cmd === "version") {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "cxp-gate (CXP/1.0 AI-Agent Execution Gate — Unified Gateway, Proxy, Auto-Policy Inference, stdio & Sidecar)",
        `Version: ${VERSION}`,
        "",
        "Commands:",
        "  install        Scaffold local identity, principals, policies & gateway config (idempotent, local-only)",
        "  protect        One-command enforce/audit/lockdown gateway in front of an existing MCP or HTTP target",
        "  gateway        Single-process enforce gateway: auto-infers MCP tool schemas, ephemeral workload keys & caps (no 2-proxy hop)",
        "  init-policies  Auto-infer fail-closed ToolPolicyContracts JSON from an MCP tools/list export",
        "  proxy          Start an MCP Streamable HTTP / REST admission gate proxy (GET /_cxp/blast-radius & /_cxp/inferred-policies)",
        "  sidecar        Optional outbound signing sidecar for multi-hop sub-agent cryptographic attenuation",
        "  stdio          Wrap any local MCP stdio server (`npx -y @cxp-js/gate stdio --mode audit -- <cmd> [args...]`)",
        "  evaluate       Verify an MCP tools/call or JSON API mutation against a CXP-001 mandate & policy contracts",
        "",
        "Distributed replay & velocity stores (gateway/protect/proxy/stdio/evaluate):",
        "  --redis-url <url>      or CXP_REDIS_URL    (e.g. redis://localhost:6379/0)",
        "  --postgres-url <url>   or CXP_POSTGRES_URL (e.g. postgres://user:pass@localhost:5432/cxp)",
      ].join("\n")
    );
    process.exit(0);
  }

  const rawArgs = process.argv.slice(3);
  const sepIdx = rawArgs.indexOf("--");
  const flagArgs = sepIdx >= 0 ? rawArgs.slice(0, sepIdx) : rawArgs;
  const childCmdArgs = sepIdx >= 0 ? rawArgs.slice(sepIdx + 1) : [];

  const { values } = parseArgs({
    args: flagArgs,
    options: {
      payload: { type: "string" },
      mandate: { type: "string" },
      principals: { type: "string" },
      policies: { type: "string" },
      "from-tools": { type: "string" },
      out: { type: "string" },
      tools: { type: "string" },
      envs: { type: "string" },
      "max-usd": { type: "string" },
      "max-window-usd": { type: "string" },
      "max-calls": { type: "string" },
      "window-seconds": { type: "string" },
      "gate-key": { type: "string" },
      "agent-key": { type: "string" },
      grant: { type: "string" },
      report: { type: "string" },
      upstream: { type: "string" },
      target: { type: "string" },
      config: { type: "string" },
      force: { type: "boolean", default: false },
      port: { type: "string", default: "8787" },
      mode: { type: "string" },
      "telemetry-url": { type: "string" },
      "sensor-id": { type: "string" },
      "api-key": { type: "string" },
      "redis-url": { type: "string" },
      "postgres-url": { type: "string" },
    },
  });

  const parseMode = (raw?: string): GateMode | undefined => {
    if (raw === undefined) return undefined;
    if (raw === "enforce" || raw === "audit" || raw === "lockdown") return raw;
    throw new Error(`Invalid --mode: ${raw} (expected enforce, audit, or lockdown)`);
  };
  const mode: GateMode = parseMode(values.mode) ?? "audit";
  const toolPolicies = loadPolicies(values.policies);

  const pushTelemetry = (tracker: AuditBlastRadiusTracker, envLabel: string): void => {
    const telemetryUrl = values["telemetry-url"];
    if (!telemetryUrl) return;
    const report = tracker.report(mode);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    const apiKey = values["api-key"] ?? process.env.CXP_API_KEY;
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    void fetch(telemetryUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        sensorId: values["sensor-id"] ?? `cxp-gate-${process.pid}`,
        environment: envLabel,
        mode,
        totalToolCalls: report.totalToolCalls,
        unsignedCalls: report.unsignedCalls,
        wouldBlockCalls: report.wouldBlockCalls,
        cumulativeExposureUsd: report.cumulativeExposureUsd,
        maxSingleCallUsd: report.maxSingleCallUsd,
        distinctTools: report.distinctTools,
        findingsByReason: report.findingsByReason,
      }),
    }).catch(() => {
      // Telemetry push is non-blocking; never interrupts local gate enforcement
    });
  };

  if (cmd === "init-policies") {
    if (!values["from-tools"]) {
      console.error(
        JSON.stringify({
          error: "--from-tools <mcp-tools-list.json> is required for init-policies",
        })
      );
      process.exit(1);
    }
    const rawCatalog = loadJson<{ tools?: McpToolDefinition[]; result?: { tools?: McpToolDefinition[] } } | McpToolDefinition[]>(
      values["from-tools"]
    );
    const toolsList: McpToolDefinition[] = Array.isArray(rawCatalog)
      ? rawCatalog
      : Array.isArray(rawCatalog.tools)
        ? rawCatalog.tools
        : Array.isArray(rawCatalog.result?.tools)
          ? rawCatalog.result.tools
          : [];
    const inferred = inferToolPolicyContracts(toolsList);
    const serialized = JSON.stringify(inferred.policies, null, 2);
    if (values.out) {
      writeFileSync(values.out, serialized, "utf8");
      console.log(
        JSON.stringify({
          status: "generated",
          tools_inferred: inferred.details.length,
          out: values.out,
          packs: inferred.details.map((d) => ({ tool: d.tool, pack: d.policyPack, risk: d.riskLevel })),
        })
      );
    } else {
      console.log(serialized);
    }
    return;
  }

  if (cmd === "install") {
    const outDir = values.out ?? ".";
    mkdirSync(outDir, { recursive: true });
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const notBefore = nowIso;
    const notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

    let catalogTools: McpToolDefinition[] | undefined;
    if (values["from-tools"]) {
      catalogTools = loadToolsCatalog(values["from-tools"]);
    }
    const inferredPolicies =
      catalogTools !== undefined ? inferToolPolicyContracts(catalogTools).policies : undefined;

    const created: string[] = [];
    const skipped: string[] = [];
    const writeScaffold = (name: string, content: string): void => {
      const fullPath = join(outDir, name);
      if (existsSync(fullPath) && !values.force) {
        skipped.push(name);
        return;
      }
      writeFileSync(fullPath, content, "utf8");
      created.push(name);
    };

    const identityPath = join(outDir, "cxp.identity.json");
    let agentPublicKey: CxpPublicKey;
    let gatePublicKey: CxpPublicKey;
    if (existsSync(identityPath) && !values.force) {
      const existing = loadJson<{
        agent?: { public_key?: CxpPublicKey };
        gate?: { public_key?: CxpPublicKey };
      }>(identityPath);
      if (existing.agent?.public_key && existing.gate?.public_key) {
        agentPublicKey = existing.agent.public_key;
        gatePublicKey = existing.gate.public_key;
        skipped.push("cxp.identity.json");
      } else {
        throw new Error(`${identityPath} exists but is missing agent/gate public keys; pass --force to regenerate`);
      }
    } else {
      const agent = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "agent:local", createdAt: nowIso });
      const gate = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "gate:local", createdAt: nowIso });
      agentPublicKey = agent.publicKey;
      gatePublicKey = gate.publicKey;
      writeScaffold(
        "cxp.identity.json",
        JSON.stringify(
          {
            v: "1.0",
            issuer: "cxp-gate-install",
            created_at: nowIso,
            note: "LOCAL ONLY — private keys stay on this machine. Never commit this file.",
            agent: { kid: agent.kid, alg: agent.alg, private_key: agent.privateKey, public_key: agent.publicKey },
            gate: { kid: gate.kid, alg: gate.alg, private_key: gate.privateKey, public_key: gate.publicKey },
          },
          null,
          2
        ) + "\n"
      );
    }

    const directory: PrincipalDirectory = {
      v: "1.0",
      issuer: "cxp-gate-install",
      updated_at: nowIso,
      keys: [
        publicKeyToPrincipalEntry(agentPublicKey, "ai-agent", { notBefore, notAfter }),
        publicKeyToPrincipalEntry(gatePublicKey, "witness", { notBefore, notAfter }),
      ],
      circuit_breakers: [],
    };
    writeScaffold("cxp-principals.json", JSON.stringify(directory, null, 2) + "\n");
    writeScaffold("cxp-policies.json", JSON.stringify(inferredPolicies ?? {}, null, 2) + "\n");

    const allowedTools =
      parseCsv(values.tools) ??
      (catalogTools && catalogTools.length > 0 ? catalogTools.map((t) => t.name) : undefined) ??
      DEFAULT_TOOLS;
    const allowedEnvs = parseCsv(values.envs) ?? DEFAULT_ENVS;
    writeScaffold(
      "cxp.gateway.json",
      JSON.stringify(
        {
          v: "1.0",
          mode: "audit",
          defaultScope: {
            allowed_tools: allowedTools,
            allowed_envs: allowedEnvs,
            max_amount_usd: Number(values["max-usd"] ?? "500"),
            max_window_spend_usd: Number(values["max-window-usd"] ?? "1000"),
            max_calls_per_window: Number(values["max-calls"] ?? "25"),
            window_seconds: Number(values["window-seconds"] ?? "300"),
            require_human_quorum: false,
          },
          principals: "./cxp-principals.json",
          policies: "./cxp-policies.json",
        },
        null,
        2
      ) + "\n"
    );

    console.log(
      JSON.stringify(
        {
          status: "installed",
          out: outDir,
          created,
          skipped,
          next: "npx -y @cxp-js/gate protect --target http://localhost:3000",
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === "protect") {
    const configPath =
      values.config ??
      (existsSync("cxp.gateway.json") ? "cxp.gateway.json" : undefined);
    const cfg: ProtectConfig = configPath ? loadJson<ProtectConfig>(configPath) : {};
    const target = values.target ?? values.upstream;
    if (!target) {
      console.error(JSON.stringify({ error: "--target <url> is required for protect mode" }));
      process.exit(1);
    }
    const protectMode: GateMode = parseMode(values.mode) ?? parseMode(cfg.mode) ?? "audit";
    const port = Number(values.port ?? "8787");
    const scopeCfg = cfg.defaultScope;
    const allowedTools = parseCsv(values.tools) ?? scopeCfg?.allowed_tools ?? DEFAULT_TOOLS;
    const allowedEnvs = parseCsv(values.envs) ?? scopeCfg?.allowed_envs ?? DEFAULT_ENVS;
    const defaultScope: CapabilityScope = {
      allowed_tools: allowedTools,
      allowed_envs: allowedEnvs,
      max_amount_usd: Number(values["max-usd"] ?? scopeCfg?.max_amount_usd ?? 500),
      max_window_spend_usd: Number(values["max-window-usd"] ?? scopeCfg?.max_window_spend_usd ?? 1000),
      max_calls_per_window: Number(values["max-calls"] ?? scopeCfg?.max_calls_per_window ?? 25),
      window_seconds: Number(values["window-seconds"] ?? scopeCfg?.window_seconds ?? 300),
      require_human_quorum: scopeCfg?.require_human_quorum ?? false,
      ...(scopeCfg?.arg_constraints !== undefined ? { arg_constraints: scopeCfg.arg_constraints } : {}),
    };

    const principalsSource =
      values.principals ??
      (cfg.principals
        ? resolveConfigPath(configPath, cfg.principals)
        : existsSync("cxp-principals.json")
          ? "cxp-principals.json"
          : undefined);
    const policiesPath =
      values.policies ??
      (cfg.policies
        ? resolveConfigPath(configPath, cfg.policies)
        : existsSync("cxp-policies.json")
          ? "cxp-policies.json"
          : undefined);
    const policies = loadPolicies(policiesPath);
    const storeBundle = await loadDistributedStores(
      values["redis-url"] ?? cfg.redis_url,
      values["postgres-url"] ?? cfg.postgres_url
    );

    const blastRadius = new AuditBlastRadiusTracker();
    const server = createUnifiedGatewayServer({
      upstreamUrl: target,
      defaultScope,
      mode: protectMode,
      autoInferSchemas: true,
      blastRadiusTracker: blastRadius,
      ...(storeBundle
        ? { nonceStore: storeBundle.nonceStore, velocityTracker: storeBundle.velocityTracker }
        : {}),
      ...(principalsSource ? { getDirectory: createDirectoryLoader(principalsSource) } : {}),
      ...(policies !== undefined ? { toolPolicies: policies } : {}),
      onReceipt() {
        pushTelemetry(blastRadius, "protect");
      },
    });
    server.listen(port, "127.0.0.1", () => {
      if (protectMode === "audit") {
        process.stderr.write(
          "[cxp-gate protect] WARNING: audit mode forwards traffic and records would-block findings only. Pass --mode enforce to block or --mode lockdown to deny all.\n"
        );
      }
      console.log(
        JSON.stringify({
          status: "listening",
          component: "cxp-protect-gateway",
          url: `http://127.0.0.1:${port}`,
          target,
          mode: protectMode,
          redirect: `Point your agent framework at http://127.0.0.1:${port} instead of ${target}`,
          blast_radius_url: `http://127.0.0.1:${port}/_cxp/blast-radius`,
          inferred_policies_url: `http://127.0.0.1:${port}/_cxp/inferred-policies`,
        })
      );
    });
    return;
  }

  if (cmd === "gateway") {
    if (!values.upstream) {
      console.error(JSON.stringify({ error: "--upstream is required for gateway mode" }));
      process.exit(1);
    }
    const port = Number(values.port ?? "8787");
    const allowedTools = parseCsv(values.tools) ?? DEFAULT_TOOLS;
    const allowedEnvs = parseCsv(values.envs) ?? DEFAULT_ENVS;
    const storeBundle = await loadDistributedStores(values["redis-url"], values["postgres-url"]);
    const blastRadius = new AuditBlastRadiusTracker();
    const server = createUnifiedGatewayServer({
      upstreamUrl: values.upstream,
      defaultScope: {
        allowed_tools: allowedTools,
        allowed_envs: allowedEnvs,
        max_amount_usd: Number(values["max-usd"] ?? "500"),
        max_window_spend_usd: Number(values["max-window-usd"] ?? "1000"),
        max_calls_per_window: Number(values["max-calls"] ?? "25"),
        window_seconds: Number(values["window-seconds"] ?? "300"),
        require_human_quorum: false,
      },
      mode: parseMode(values.mode) ?? "enforce",
      autoInferSchemas: true,
      blastRadiusTracker: blastRadius,
      ...(storeBundle
        ? { nonceStore: storeBundle.nonceStore, velocityTracker: storeBundle.velocityTracker }
        : {}),
      ...(values.principals ? { getDirectory: createDirectoryLoader(values.principals) } : {}),
      ...(toolPolicies !== undefined ? { toolPolicies } : {}),
      onReceipt() {
        pushTelemetry(blastRadius, "unified-gateway");
      },
    });
    server.listen(port, "127.0.0.1", () => {
      console.log(
        JSON.stringify({
          status: "listening",
          component: "cxp-unified-gateway",
          url: `http://127.0.0.1:${port}`,
          inferred_policies_url: `http://127.0.0.1:${port}/_cxp/inferred-policies`,
          blast_radius_url: `http://127.0.0.1:${port}/_cxp/blast-radius`,
          upstream: values.upstream,
          auto_infer_schemas: true,
        })
      );
    });
    return;
  }

  if (cmd === "sidecar") {
    if (!values.upstream || !values["agent-key"] || !values.grant) {
      console.error(
        JSON.stringify({
          error: "--upstream, --agent-key, and --grant are required for sidecar mode",
        })
      );
      process.exit(1);
    }
    const port = Number(values.port === "8787" ? "8786" : values.port ?? "8786");
    const agentPrivateKey = loadJson<CxpPrivateKey>(values["agent-key"]);
    const rawGrant = loadJson<DelegationGrant | DelegationGrant[]>(values.grant);
    const delegationChain = Array.isArray(rawGrant) ? rawGrant : [rawGrant];
    const server = createSigningSidecarServer({
      upstreamGateUrl: values.upstream,
      agentPrivateKey,
      getDelegationChain: () => delegationChain,
    });
    server.listen(port, "127.0.0.1", () => {
      console.log(
        JSON.stringify({
          status: "listening",
          component: "cxp-signing-sidecar",
          url: `http://127.0.0.1:${port}`,
          upstream_gate: values.upstream,
          agent_kid: agentPrivateKey.kid,
          grant_hops: delegationChain.length,
        })
      );
    });
    return;
  }

  if (cmd === "evaluate") {
    if (!values.payload || !values.mandate || !values.principals) {
      console.error(
        JSON.stringify({
          allowed: false,
          error: "--payload, --mandate, and --principals are required",
        })
      );
      process.exit(1);
    }
    const evalMode: GateMode = parseMode(values.mode) ?? "enforce";
    const gatePrivateKey = loadOrCreateGateKey(values["gate-key"], "cxp_cli_gate_ephemeral");
    const getDirectory = createDirectoryLoader(values.principals);
    const storeBundle = await loadDistributedStores(values["redis-url"], values["postgres-url"]);
    try {
      const result = await evaluateGateAsync({
        payload: loadJson<unknown>(values.payload),
        mandate: loadJson<ExecutionMandate>(values.mandate),
        directory: await getDirectory(),
        gatePrivateKey,
        mode: evalMode,
        ...(storeBundle
          ? { nonceStore: storeBundle.nonceStore, velocityTracker: storeBundle.velocityTracker }
          : {}),
        ...(toolPolicies !== undefined ? { toolPolicies } : {}),
      });
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.allowed ? 0 : 1);
    } finally {
      await storeBundle?.close();
    }
  }

  if (cmd === "proxy") {
    if (!values.upstream) {
      console.error(JSON.stringify({ error: "--upstream is required" }));
      process.exit(1);
    }
    if (mode === "enforce" && !values.principals) {
      console.error(JSON.stringify({ error: "--principals is required in enforce mode" }));
      process.exit(1);
    }
    const port = Number(values.port ?? "8787");
    const gatePrivateKey = loadOrCreateGateKey(values["gate-key"], "cxp_proxy_gate_01");
    const getDirectory = createDirectoryLoader(values.principals);
    const storeBundle = await loadDistributedStores(values["redis-url"], values["postgres-url"]);
    const blastRadius = new AuditBlastRadiusTracker();
    const server = createGateProxyServer({
      upstreamUrl: values.upstream,
      getDirectory,
      gatePrivateKey,
      mode,
      blastRadiusTracker: blastRadius,
      ...(storeBundle
        ? { nonceStore: storeBundle.nonceStore, velocityTracker: storeBundle.velocityTracker }
        : {}),
      onReceipt() {
        pushTelemetry(blastRadius, "http-proxy");
      },
      ...(toolPolicies !== undefined ? { toolPolicies } : {}),
    });
    server.listen(port, "127.0.0.1", () => {
      console.log(
        JSON.stringify({
          status: "listening",
          url: `http://127.0.0.1:${port}`,
          blast_radius_url: `http://127.0.0.1:${port}/_cxp/blast-radius`,
          upstream: values.upstream,
          mode,
          gate_kid: gatePrivateKey.kid,
          gate_alg: gatePrivateKey.alg,
          ephemeral_gate_key: !values["gate-key"],
        })
      );
    });
    return;
  }

  if (cmd === "stdio") {
    const childCmd = childCmdArgs[0];
    if (!childCmd) {
      console.error(
        JSON.stringify({
          error: "Provide the wrapped MCP server command after `--`, e.g.: cxp-gate stdio --mode audit -- node server.js",
        })
      );
      process.exit(1);
    }
    if (mode === "enforce" && !values.principals) {
      console.error(JSON.stringify({ error: "--principals is required in enforce mode" }));
      process.exit(1);
    }
    const gatePrivateKey = loadOrCreateGateKey(values["gate-key"], "cxp_stdio_gate_01");
    const getDirectory = createDirectoryLoader(values.principals);
    const storeBundle = await loadDistributedStores(values["redis-url"], values["postgres-url"]);
    const blastRadius = new AuditBlastRadiusTracker();

    const { child } = createStdioMcpGateProxy({
      command: childCmd,
      args: childCmdArgs.slice(1),
      gateOptions: {
        getDirectory,
        gatePrivateKey,
        mode,
        blastRadiusTracker: blastRadius,
        ...(storeBundle
          ? { nonceStore: storeBundle.nonceStore, velocityTracker: storeBundle.velocityTracker }
          : {}),
        ...(toolPolicies !== undefined ? { toolPolicies } : {}),
        onReceipt(res) {
          process.stderr.write(
            `[cxp-gate stdio][${res.decision}] tool=${res.mutation.tool} amount_usd=${res.mutation.amountUsd} reason=${res.reason}\n`
          );
        },
      },
    });

    child.on("exit", (code) => {
      const report = blastRadius.report(mode);
      if (values.report) {
        writeFileSync(values.report, JSON.stringify(report, null, 2), "utf8");
      }
      pushTelemetry(blastRadius, "stdio-local");
      process.stderr.write(`[cxp-gate stdio] blast-radius summary: ${JSON.stringify(report)}\n`);
      process.exit(code ?? 0);
    });
    return;
  }

  console.error(JSON.stringify({ error: `Unknown command: ${cmd}` }));
  process.exit(1);
}

main().catch((err) => {
  console.error(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
});
