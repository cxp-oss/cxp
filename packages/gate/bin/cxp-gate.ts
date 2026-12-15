#!/usr/bin/env node
/**
 * cxp-gate — CXP/1.0 AI-Agent Execution Gate CLI (Unified Gateway, Proxy, stdio, Auto-Policy Inference & Sidecar).
 *
 * Usage:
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

import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { generateKeyPair, type CxpPrivateKey } from "../../sign/src/index.ts";
import {
  AuditBlastRadiusTracker,
  createGateProxyServer,
  createSigningSidecarServer,
  createStdioMcpGateProxy,
  createUnifiedGatewayServer,
  evaluateGate,
  inferToolPolicyContracts,
  type DelegationGrant,
  type ExecutionMandate,
  type GateMode,
  type McpToolDefinition,
  type PrincipalDirectory,
  type ToolPolicyContract,
} from "../src/index.ts";

function loadJson<T>(filePath: string): T {
  return JSON.parse(readFileSync(filePath, "utf8")) as T;
}

function loadPolicies(path?: string): Record<string, ToolPolicyContract> | undefined {
  if (!path) return undefined;
  return loadJson<Record<string, ToolPolicyContract>>(path);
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

async function main(): Promise<void> {
  const cmd = process.argv[2];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "cxp-gate (CXP/1.0 AI-Agent Execution Gate — Unified Gateway, Proxy, Auto-Policy Inference, stdio & Sidecar)",
        "",
        "Commands:",
        "  gateway        Single-process enforce gateway: auto-infers MCP tool schemas, ephemeral workload keys & caps (no 2-proxy hop)",
        "  init-policies  Auto-infer fail-closed ToolPolicyContracts JSON from an MCP tools/list export",
        "  proxy          Start an MCP Streamable HTTP / REST admission gate proxy (GET /_cxp/blast-radius & /_cxp/inferred-policies)",
        "  sidecar        Optional outbound signing sidecar for multi-hop sub-agent cryptographic attenuation",
        "  stdio          Wrap any local MCP stdio server (`npx -y @cxp-js/gate stdio --mode audit -- <cmd> [args...]`)",
        "  evaluate       Verify an MCP tools/call or JSON API mutation against a CXP-001 mandate & policy contracts",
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
      "max-usd": { type: "string", default: "500" },
      "max-window-usd": { type: "string", default: "1000" },
      "max-calls": { type: "string", default: "25" },
      "window-seconds": { type: "string", default: "300" },
      "gate-key": { type: "string" },
      "agent-key": { type: "string" },
      grant: { type: "string" },
      report: { type: "string" },
      upstream: { type: "string" },
      port: { type: "string", default: "8787" },
      mode: { type: "string", default: "audit" },
      "telemetry-url": { type: "string" },
      "sensor-id": { type: "string" },
      "api-key": { type: "string" },
    },
  });

  const mode: GateMode = values.mode === "enforce" ? "enforce" : "audit";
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

  if (cmd === "gateway") {
    if (!values.upstream) {
      console.error(JSON.stringify({ error: "--upstream is required for gateway mode" }));
      process.exit(1);
    }
    const port = Number(values.port ?? "8787");
    const allowedTools = values.tools
      ? values.tools.split(",").map((s) => s.trim()).filter(Boolean)
      : ["db.execute_query", "crm.export_contacts", "stripe_refund", "issue_refund", "lookup_order"];
    const allowedEnvs = values.envs
      ? values.envs.split(",").map((s) => s.trim()).filter(Boolean)
      : ["staging", "prod-support", "default"];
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
      autoInferSchemas: true,
      blastRadiusTracker: blastRadius,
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
    const evalMode: GateMode = values.mode === "audit" ? "audit" : "enforce";
    const gatePrivateKey = loadOrCreateGateKey(values["gate-key"], "cxp_cli_gate_ephemeral");
    const getDirectory = createDirectoryLoader(values.principals);
    const result = evaluateGate({
      payload: loadJson<unknown>(values.payload),
      mandate: loadJson<ExecutionMandate>(values.mandate),
      directory: await getDirectory(),
      gatePrivateKey,
      mode: evalMode,
      ...(toolPolicies !== undefined ? { toolPolicies } : {}),
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.allowed ? 0 : 1);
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
    const blastRadius = new AuditBlastRadiusTracker();
    const server = createGateProxyServer({
      upstreamUrl: values.upstream,
      getDirectory,
      gatePrivateKey,
      mode,
      blastRadiusTracker: blastRadius,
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
    const blastRadius = new AuditBlastRadiusTracker();

    const { child } = createStdioMcpGateProxy({
      command: childCmd,
      args: childCmdArgs.slice(1),
      gateOptions: {
        getDirectory,
        gatePrivateKey,
        mode,
        blastRadiusTracker: blastRadius,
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
