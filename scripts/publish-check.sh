#!/usr/bin/env bash
# Prove the artifacts are installable *as a consumer would install them*.
#
#   scripts/publish-check.sh          build, pack, then verify everything
#
# Nothing here touches a registry. Every install is from a local tarball or
# wheel, into a throwaway directory, with no access to the monorepo sources —
# so a relative import that escapes the package, a missing file in `files`, or a
# stray runtime dependency fails here instead of after `npm publish`.
#
# Checks:
#   1. @cxp-js/* tarballs install into a clean project (no monorepo node_modules).
#   2. Bare-specifier resolution works for all eight packages, including the
#      `@cxp-js/sign/ml-dsa-65` subpath export.
#   3. A hybrid ECDSA P-256 + ML-DSA-65 sign/verify round-trip returns true.
#   4. A gate evaluation produces an execution receipt that verifies.
#   5. `npm ls --omit=dev` lists no dependency outside the @cxp-js scope.
#   6. All CLIs, including `cxp-proxy wrap --help`, run from node_modules/.bin.
#   7. The wheel installs into a fresh venv, `cxp_gate` imports, gates, verifies,
#      exposes Merkle and distributed stores, and `cxp-verify` runs.
#   8. Documentation snippets tagged `cxp-snippet` execute against the wheel.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="${NODE_BIN:-node}"
[ -x "${NODE_BIN}" ] || NODE_BIN="$(command -v node)"

SCRATCH="${ROOT}/.publish-check"
NPM_DIR="${SCRATCH}/npm-consumer"
PY_DIR="${SCRATCH}/python-consumer"

log() { printf '\033[1;32m==> \033[0m%s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2; exit 1; }

command -v npm >/dev/null || fail "npm is not on PATH"
command -v python3 >/dev/null || fail "python3 is not on PATH"

log "Enforcing zero third-party runtime dependencies"
"${ROOT}/scripts/check-zero-deps.sh"

log "Building and packing local artifacts"
"${ROOT}/scripts/pack.sh" >/dev/null

rm -rf "${SCRATCH}"
mkdir -p "${NPM_DIR}" "${PY_DIR}"

# ---------------------------------------------------------------- npm consumer
log "Installing tarballs into a clean consumer project"
cat >"${NPM_DIR}/package.json" <<'JSON'
{ "name": "cxp-consumer-check", "private": true, "type": "module" }
JSON

TARBALLS=("${ROOT}"/dist/npm/*.tgz)
[ "${#TARBALLS[@]}" -eq 8 ] || fail "expected 8 tarballs in dist/npm, found ${#TARBALLS[@]}"

( cd "${NPM_DIR}" && npm install --no-audit --no-fund --omit=dev "${TARBALLS[@]}" >/dev/null )

log "Asserting no third-party runtime dependency is installed"
DEP_NAMES="$(
  cd "${NPM_DIR}" && npm ls --omit=dev --all --json 2>/dev/null |
    "${NODE_BIN}" --input-type=module -e '
      let raw = "";
      for await (const chunk of process.stdin) raw += chunk;
      const seen = new Set();
      const walk = (node) => {
        for (const [name, child] of Object.entries(node.dependencies ?? {})) {
          if (seen.has(name)) continue;
          seen.add(name);
          walk(child);
        }
      };
      walk(JSON.parse(raw));
      console.log([...seen].sort().join("\n"));
    '
)"
[ -n "${DEP_NAMES}" ] || fail "npm ls reported no dependencies at all"
while IFS= read -r name; do
  [ -z "${name}" ] && continue
  case "${name}" in
    @cxp-js/*) ;;
    *) fail "third-party runtime dependency installed: ${name}" ;;
  esac
done <<<"${DEP_NAMES}"

log "Running consumer import, signing, gate and verifier probe"
( cd "${NPM_DIR}" && "${NODE_BIN}" --input-type=module <<'PROBE'
import { createHash } from "node:crypto";
import * as canonicalize from "@cxp-js/canonicalize";
import * as sign from "@cxp-js/sign";
import * as mldsa from "@cxp-js/sign/ml-dsa-65";
import * as merkle from "@cxp-js/merkle";
import * as gate from "@cxp-js/gate";
import * as gateStore from "@cxp-js/gate-store";
import * as verify from "@cxp-js/verify";
import * as adapters from "@cxp-js/adapters";
import * as adaptersMcp from "@cxp-js/adapters/mcp";
import * as adaptersGuard from "@cxp-js/adapters/guard";
import * as adaptersClaude from "@cxp-js/adapters/claude";
import * as adaptersLangGraph from "@cxp-js/adapters/langgraph";
import * as adaptersOpenAIAgents from "@cxp-js/adapters/openai-agents";
import * as adaptersVercelAI from "@cxp-js/adapters/vercel-ai";
import * as adaptersProxy from "@cxp-js/adapters/proxy";
import * as adaptersK8s from "@cxp-js/adapters/k8s";
import * as adaptersPostgres from "@cxp-js/adapters/postgres";
import * as adaptersStripe from "@cxp-js/adapters/stripe";
import * as adaptersTerraform from "@cxp-js/adapters/terraform";
import * as adaptersAws from "@cxp-js/adapters/aws";
import * as adaptersHandoff from "@cxp-js/adapters/handoff";
import { createServer } from "node:http";
import * as cli from "@cxp-js/cli";

const ok = (label, condition) => {
  if (!condition) {
    console.error(`  FAIL ${label}`);
    process.exit(1);
  }
  console.log(`  ok   ${label}`);
};

ok("@cxp-js/canonicalize resolves", typeof canonicalize.canonicalize === "function");
ok("@cxp-js/sign resolves", typeof sign.signCanonicalObject === "function");
ok("@cxp-js/sign/ml-dsa-65 subpath resolves", Object.keys(mldsa).length > 0);
ok("@cxp-js/merkle resolves", typeof merkle.buildMerkleTree === "function");
ok(
  "@cxp-js/gate resolves",
  typeof gate.evaluateGate === "function" &&
    typeof gate.evaluateToolGate === "function" &&
    typeof gate.evaluateToolGateAsync === "function"
);
ok(
  "@cxp-js/gate-store resolves",
  typeof gateStore.createRedisStores === "function" && typeof gateStore.createPostgresStores === "function"
);
const redisStores = gateStore.createRedisStores({ url: "redis://127.0.0.1:1/0" });
const pgStores = gateStore.createPostgresStores({ connectionString: "postgres://u:p@127.0.0.1:1/db" });
ok(
  "@cxp-js/gate-store exposes async nonce, velocity and tool-gate stores",
  typeof redisStores.nonceStore.hasAndMark === "function" &&
    typeof redisStores.velocityTracker.checkAndReserve === "function" &&
    typeof redisStores.toolGateStore.checkAndReserve === "function" &&
    typeof pgStores.nonceStore.hasAndMark === "function" &&
    typeof pgStores.velocityTracker.checkAndReserve === "function" &&
    typeof pgStores.toolGateStore.checkAndReserve === "function"
);
await redisStores.close();
await pgStores.close();
ok("@cxp-js/verify resolves", typeof verify.verifyExecutionReceiptWithDiscovery === "function");
ok(
  "@cxp-js/cli resolves",
  typeof cli.createFrameSigner === "function" &&
    typeof cli.createWrappedStdioProcess === "function" &&
    typeof cli.resolveWrapStore === "function"
);

// RFC 8785 known answer: keys sort by UTF-16 code unit, -0 becomes 0.
ok(
  "RFC 8785 canonicalization",
  canonicalize.canonicalize({ b: 1, a: [2, -0, 1e21] }) === '{"a":[2,0,1e+21],"b":1}'
);

const machine = { alg: "hybrid-ecdsa-p256-mldsa65" };
const signer = sign.generateKeyPair({ kid: "check:signer", ...machine });

const body = { tool: "deploy", env: "staging" };
const signed = sign.signCanonicalObject("CXP-CHECK/1.0\n", body, signer.privateKey);
ok(
  "hybrid ECDSA P-256 + ML-DSA-65 round-trip",
  sign.verifyCanonicalObject("CXP-CHECK/1.0\n", body, signed.sigs, signer.publicKey).valid === true
);

// A one-byte mutation must not verify.
ok(
  "tampered body is rejected",
  sign.verifyCanonicalObject("CXP-CHECK/1.0\n", { tool: "deploy", env: "prod" }, signed.sigs, signer.publicKey)
    .valid === false
);

const digest = createHash("sha256").update(canonicalize.canonicalizeToBytes(body)).digest("hex");
ok("canonicalizeToBytes feeds a digest", digest === signed.sha256);

const tree = merkle.buildMerkleTree([signed.sha256, digest]);
ok(
  "merkle inclusion proof verifies",
  merkle.verifyInclusionProof(merkle.generateInclusionProof(tree, 0, "check"), {
    expectedRootHash: tree.rootHash,
  }) === true
);

// End-to-end gate: human caps the agent, agent signs a single-use mandate.
const human = sign.generateKeyPair({ kid: "check:human" });
const agent = sign.generateKeyPair({ kid: "check:agent", ...machine });
const gateKey = sign.generateKeyPair({ kid: "check:gate", ...machine });

const directory = {
  v: "1.0",
  issuer: "https://check.example",
  updated_at: "2026-12-14T00:00:00Z",
  keys: [
    gate.publicKeyToPrincipalEntry(human.publicKey, "human"),
    gate.publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    gate.publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
};

const grant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: {
    allowed_tools: ["issue_refund"],
    allowed_envs: ["staging"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 5,
    window_seconds: 300,
    require_human_quorum: false,
  },
});

const call = (amount) => ({
  jsonrpc: "2.0",
  id: `req-${amount}`,
  method: "tools/call",
  params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: amount, env: "staging" } },
});

const within = gate.evaluateGate({
  payload: call(120),
  mandate: gate.createExecutionMandate(agent.privateKey, call(120), { delegationChain: [grant] }),
  directory,
  gatePrivateKey: gateKey.privateKey,
  velocityTracker: new gate.InMemoryVelocityTracker(),
  nonceStore: new gate.InMemoryNonceStore(),
});
ok("gate allows a mandate inside the human's cap", within.allowed === true);
ok("gate issues a verifiable receipt", gate.verifyExecutionReceipt(within.receipt, gateKey.publicKey).valid === true);

const escalated = gate.evaluateGate({
  payload: call(50000),
  mandate: gate.createExecutionMandate(agent.privateKey, call(50000), { delegationChain: [grant] }),
  directory,
  gatePrivateKey: gateKey.privateKey,
  velocityTracker: new gate.InMemoryVelocityTracker(),
  nonceStore: new gate.InMemoryNonceStore(),
});
ok("gate denies an amount above the cap", escalated.allowed === false);
ok("denial carries a reason", typeof escalated.reason === "string" && escalated.reason.length > 0);

// Replay: the same mandate must not be accepted twice.
const replayMandate = gate.createExecutionMandate(agent.privateKey, call(120), { delegationChain: [grant] });
const stores = { velocityTracker: new gate.InMemoryVelocityTracker(), nonceStore: new gate.InMemoryNonceStore() };
const first = gate.evaluateGate({ payload: call(120), mandate: replayMandate, directory, gatePrivateKey: gateKey.privateKey, ...stores });
const second = gate.evaluateGate({ payload: call(120), mandate: replayMandate, directory, gatePrivateKey: gateKey.privateKey, ...stores });
ok("single-use nonce blocks replay", first.allowed === true && second.allowed === false);

// Adapter enforcement probe: MCP middleware blocks escalation, handoff rejects widening.
ok(
  "@cxp-js/adapters resolves",
  typeof adapters.createAdapterGate === "function" &&
    typeof adaptersMcp.createMcpGateMiddleware === "function" &&
    typeof adaptersGuard.protectMcpServer === "function" &&
    typeof adaptersGuard.resolveStores === "function" &&
    typeof adaptersClaude.createClaudeToolLoop === "function" &&
    typeof adaptersLangGraph.createLangGraphToolNode === "function" &&
    typeof adaptersOpenAIAgents.wrapOpenAIAgentsTool === "function" &&
    typeof adaptersOpenAIAgents.protectOpenAIAgentsHandoff === "function" &&
    typeof adaptersVercelAI.wrapVercelAITool === "function" &&
    typeof adaptersVercelAI.cxpTools === "function" &&
    typeof adaptersProxy.createCxpProxyServer === "function" &&
    typeof adaptersProxy.createCxpFetchAgent === "function" &&
    typeof adaptersProxy.resolveDetachedMandate === "function" &&
    typeof adaptersK8s.wrapKubernetesRequest === "function" &&
    typeof adaptersK8s.wrapKubernetesApi === "function" &&
    typeof adaptersK8s.parseKubernetesRequest === "function" &&
    typeof adaptersPostgres.wrapPostgresQuery === "function" &&
    typeof adaptersPostgres.wrapPostgresClient === "function" &&
    typeof adaptersPostgres.buildPostgresToolPolicy === "function" &&
    typeof adaptersStripe.wrapStripeFetch === "function" &&
    typeof adaptersStripe.wrapStripeSink === "function" &&
    typeof adaptersStripe.parseStripeRequest === "function" &&
    typeof adaptersTerraform.wrapTerraformCli === "function" &&
    typeof adaptersTerraform.parseTerraformCli === "function" &&
    typeof adaptersTerraform.hashTerraformPlan === "function" &&
    typeof adaptersAws.wrapAwsRequest === "function" &&
    typeof adaptersAws.parseAwsCall === "function" &&
    typeof adaptersAws.hashAwsMutation === "function" &&
    typeof adaptersHandoff.attenuateSubAgentHandoff === "function"
);

// One-call guard probe: a denied call never reaches the handler, an in-scope
// call does, and both receipts verify offline.
let guardCalls = 0;
const guardServer = await adaptersGuard.protectMcpServer(
  {
    refund: (args) => {
      guardCalls++;
      return { refunded: args.amount_usd };
    },
  },
  {
    store: "memory",
    pqMode: "compliance",
    budgetUsd: 50,
    tools: { refund: { maxAmountUsd: 50 } },
  }
);
const guardDenied = await guardServer.callTool("refund", { amount_usd: 5000 });
const guardCallsAfterDeny = guardCalls;
const guardAllowed = await guardServer.callTool("refund", { amount_usd: 25 });
ok(
  "@cxp-js/adapters/guard allows and denies with verified receipts",
  guardDenied.decision === "DENY" &&
    guardDenied.isError === true &&
    guardDenied.reason === "amount_cap_exceeded" &&
    guardCallsAfterDeny === 0 &&
    guardAllowed.decision === "ALLOW" &&
    guardCalls === 1 &&
    gate.verifyExecutionReceipt(guardDenied.receipt, guardServer.gate.gatePublicKey).valid === true &&
    gate.verifyExecutionReceipt(guardAllowed.receipt, guardServer.gate.gatePublicKey).valid === true
);
await guardServer.close();
const adapterOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [grant],
  directory,
  gatePrivateKey: gateKey.privateKey,
};
const adapterMw = adaptersMcp.createMcpGateMiddleware(adapterOpts);
const adapterClient = adapters.createAdapterGate(adapterOpts);
const signedDenied = adapters.buildSignedMcpToolCall(
  adapterClient,
  "issue_refund",
  { order_id: "ord_1", amount_usd: 50000, env: "staging" },
  { rpcId: "adapter-deny" }
);
const adapterDenied = await adapterMw.intercept(signedDenied.payload);
ok(
  "@cxp-js/adapters/mcp blocks amount escalation fail-closed",
  adapterDenied.action === "deny" &&
    adapterDenied.result.decision === "DENY" &&
    adapterDenied.result.reason === "amount_cap_exceeded"
);
const signedAllowed = adapters.buildSignedMcpToolCall(
  adapterClient,
  "issue_refund",
  { order_id: "ord_1", amount_usd: 120, env: "staging" },
  { rpcId: "adapter-allow" }
);
const adapterAllowed = await adapterMw.intercept(signedAllowed.payload);
ok("@cxp-js/adapters/mcp allows in-scope call", adapterAllowed.action === "forward" && adapterAllowed.result.allowed === true);
let handoffWideningRejected = false;
try {
  adaptersHandoff.attenuateSubAgentHandoff({
    parentPrivateKey: agent.privateKey,
    parentChain: [grant],
    childKid: "check:child",
    childScope: {
      allowed_tools: ["issue_refund", "delete_database"],
      allowed_envs: ["staging"],
      max_amount_usd: 100,
      max_window_spend_usd: 100,
      max_calls_per_window: 1,
      window_seconds: 300,
      require_human_quorum: false,
    },
  });
} catch {
  handoffWideningRejected = true;
}
ok("@cxp-js/adapters/handoff rejects sub-agent widening", handoffWideningRejected);

// OpenAI Agents and Vercel AI adapter probes: allow, deny with verified receipt, handoff widening.
let oaiCalls = 0;
const oaiTool = adaptersOpenAIAgents.wrapOpenAIAgentsTool(
  {
    name: "issue_refund",
    async invoke(_ctx) {
      oaiCalls++;
      return { ok: true };
    },
  },
  adapterOpts
);
const oaiAllowed = await oaiTool.invoke(
  {},
  JSON.stringify({ order_id: "ord_1", amount_usd: 120, env: "staging" })
);
let oaiDenyReason = "";
let oaiReceiptOk = false;
try {
  await oaiTool.invoke(
    {},
    JSON.stringify({ order_id: "ord_1", amount_usd: 50000, env: "staging" })
  );
} catch (err) {
  oaiDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  oaiReceiptOk =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/openai-agents allows and denies with verified receipt",
  oaiAllowed?.ok === true &&
    oaiCalls === 1 &&
    oaiDenyReason === "amount_cap_exceeded" &&
    oaiReceiptOk
);
let oaiHandoffWideningRejected = false;
try {
  adaptersOpenAIAgents.protectOpenAIAgentsHandoff(
    { targetName: "billing_agent", async onInvoke() { return { switched: true }; } },
    {
      ...adapterOpts,
      childKid: "check:child",
      childScope: {
        ...grant.body.scope,
        allowed_tools: ["issue_refund", "delete_database"],
      },
    }
  );
} catch {
  oaiHandoffWideningRejected = true;
}
ok("@cxp-js/adapters/openai-agents handoff rejects widening", oaiHandoffWideningRejected);

let vercelCalls = 0;
const vercelTool = adaptersVercelAI.wrapVercelAITool(
  {
    name: "issue_refund",
    async execute(_input) {
      vercelCalls++;
      return { ok: true };
    },
  },
  adapterOpts
);
const vercelAllowed = await vercelTool.execute(
  { order_id: "ord_1", amount_usd: 120, env: "staging" },
  { toolCallId: "vercel-allow" }
);
let vercelDenyReason = "";
let vercelReceiptOk = false;
try {
  await vercelTool.execute(
    { order_id: "ord_1", amount_usd: 50000, env: "staging" },
    { toolCallId: "vercel-deny" }
  );
} catch (err) {
  vercelDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  vercelReceiptOk =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/vercel-ai allows and denies with verified receipt",
  vercelAllowed?.ok === true &&
    vercelCalls === 1 &&
    vercelDenyReason === "amount_cap_exceeded" &&
    vercelReceiptOk
);

// Kubernetes sink probe: scoped get allows, resource/namespace escalation and replay deny.
const k8sScope = {
  allowed_tools: ["k8s.get", "k8s.delete"],
  allowed_envs: ["prod"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "k8s.delete": [{ path: "resource", op: "eq", value: "deployments" }],
  },
};
const k8sGrant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: k8sScope,
});
const k8sOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [k8sGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: k8sScope,
};
let k8sUpstream = 0;
const k8sReq = adaptersK8s.wrapKubernetesRequest(
  async () => {
    k8sUpstream++;
    return { ok: true };
  },
  k8sOpts
);
const k8sAllowed = await k8sReq({
  method: "GET",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
});
let k8sDenyReason = "";
let k8sReceiptOk = false;
try {
  await k8sReq({ method: "DELETE", path: "/api/v1/namespaces/prod/secrets/db-password" });
} catch (err) {
  k8sDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  k8sReceiptOk =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/k8s allows scoped get and denies disallowed resource fail-closed",
  k8sAllowed.ok === true &&
    k8sUpstream === 1 &&
    k8sDenyReason === "policy_predicate_failed:resource:eq" &&
    k8sReceiptOk
);
const k8sDelete = {
  method: "DELETE",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
};
const k8sOp = adaptersK8s.parseKubernetesRequest(k8sDelete);
const k8sMandate = gate.createExecutionMandate(
  agent.privateKey,
  adaptersK8s.buildKubernetesPayload(k8sOp, undefined),
  { delegationChain: [k8sGrant], ttlSeconds: 60 }
);
const k8sReplay = adaptersK8s.wrapKubernetesRequest(async () => ({ ok: true }), {
  ...k8sOpts,
  resolveMandate: () => k8sMandate,
});
await k8sReplay(k8sDelete);
let k8sReplayReason = "";
try {
  await k8sReplay(k8sDelete);
} catch (err) {
  k8sReplayReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
}
ok("@cxp-js/adapters/k8s rejects detached-mandate replay", k8sReplayReason === "mandate_replay_detected");

// Postgres execution-sink probe: read mode allows select, denies ddl and replay.
const pgScope = {
  allowed_tools: ["postgres.query"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
};
const pgGrant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: pgScope,
});
const pgOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [pgGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: pgScope,
  allowSql: "read",
};
let pgUpstream = 0;
const pgQuery = adaptersPostgres.wrapPostgresQuery(async () => {
  pgUpstream++;
  return { rows: [{ id: 1 }] };
}, pgOpts);
const pgAllowed = await pgQuery("SELECT 1");
let pgDenyReason = "";
let pgReceiptOk = false;
try {
  await pgQuery("DROP TABLE users");
} catch (err) {
  pgDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  pgReceiptOk =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/postgres allows select and denies ddl fail-closed",
  Array.isArray(pgAllowed.rows) &&
    pgUpstream === 1 &&
    pgDenyReason.startsWith("policy_predicate_failed:sql:") &&
    pgReceiptOk
);
const pgMandate = gate.createExecutionMandate(
  agent.privateKey,
  adaptersPostgres.buildPostgresPayload({ sql: "SELECT 1", params: [] }),
  { delegationChain: [pgGrant], ttlSeconds: 60 }
);
const pgReplay = adaptersPostgres.wrapPostgresQuery(async () => ({ rows: [] }), {
  ...pgOpts,
  resolveMandate: () => pgMandate,
});
await pgReplay("SELECT 1");
let pgReplayReason = "";
try {
  await pgReplay("SELECT 1");
} catch (err) {
  pgReplayReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
}
ok("@cxp-js/adapters/postgres rejects detached-mandate replay", pgReplayReason === "mandate_replay_detected");

// Stripe payments probe: velocity spend cap denies, replay denies.
const stripeScope = {
  allowed_tools: ["stripe.charges.create"],
  allowed_envs: ["default"],
  max_amount_usd: 100,
  max_window_spend_usd: 150,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
};
const stripeGrant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: stripeScope,
});
const stripeOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [stripeGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: stripeScope,
};
let stripeUpstream = 0;
const stripeFetch = adaptersStripe.wrapStripeFetch(async () => {
  stripeUpstream++;
  return { ok: true };
}, stripeOpts);
const stripeAllowed = await stripeFetch("https://api.stripe.example.com/v1/charges", {
  method: "POST",
  body: { amount: 8000, currency: "usd" },
});
let stripeDenyReason = "";
let stripeReceiptOk = false;
try {
  await stripeFetch("https://api.stripe.example.com/v1/charges", {
    method: "POST",
    body: { amount: 8000, currency: "usd" },
  });
} catch (err) {
  stripeDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  stripeReceiptOk =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/stripe enforces velocity spend cap fail-closed",
  stripeAllowed.ok === true &&
    stripeUpstream === 1 &&
    stripeDenyReason === "velocity_spend_cap_exceeded" &&
    stripeReceiptOk
);
const stripePayload = adaptersStripe.buildStripePayload(
  adaptersStripe.parseStripeRequest({
    method: "POST",
    path: "/v1/charges",
    body: { amount: 1000, currency: "usd" },
  })
);
const stripeMandate = gate.createExecutionMandate(agent.privateKey, stripePayload, {
  delegationChain: [stripeGrant],
  ttlSeconds: 60,
});
const stripeReplay = adaptersStripe.wrapStripeFetch(async () => ({ ok: true }), {
  ...stripeOpts,
  resolveMandate: () => stripeMandate,
});
await stripeReplay("https://api.stripe.example.com/v1/charges", {
  method: "POST",
  body: { amount: 1000, currency: "usd" },
});
let stripeReplayReason = "";
try {
  await stripeReplay("https://api.stripe.example.com/v1/charges", {
    method: "POST",
    body: { amount: 1000, currency: "usd" },
  });
} catch (err) {
  stripeReplayReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
}
ok(
  "@cxp-js/adapters/stripe rejects detached-mandate replay",
  stripeReplayReason === "mandate_replay_detected"
);

// Terraform control-plane probe: allow plan/apply, deny destroy workspace, replay denies.
const tfScope = {
  allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 20,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "terraform.destroy": [{ path: "workspace", op: "eq", value: "staging" }],
  },
};
const tfGrant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: tfScope,
});
const tfOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [tfGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: tfScope,
};
const tfPlan = {
  format_version: "1.2",
  resource_changes: [
    { address: "aws_s3_bucket.data", type: "aws_s3_bucket", change: { actions: ["create"] } },
  ],
};
let tfCalls = 0;
const terraform = adaptersTerraform.wrapTerraformCli(async (args) => {
  if (args[0] === "show") return tfPlan;
  tfCalls++;
  return { exitCode: 0, args };
}, tfOpts);
const tfPlanResult = await terraform(["plan", "-out=tfplan", "-workspace=staging"]);
const tfApplyResult = await terraform({
  args: ["apply", "tfplan"],
  planJson: tfPlan,
  workspace: "staging",
});
let tfDenyReason = "";
let tfDenyReceiptValid = false;
try {
  await terraform(["destroy", "-workspace=prod"]);
} catch (err) {
  tfDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  tfDenyReceiptValid =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/terraform gates plan/apply and denies destroy outside workspace",
  tfPlanResult?.exitCode === 0 &&
    tfApplyResult?.exitCode === 0 &&
    tfCalls === 2 &&
    tfDenyReason === "policy_predicate_failed:workspace:eq" &&
    tfDenyReceiptValid
);
const tfOp = adaptersTerraform.parseTerraformCli({
  args: ["apply", "tfplan"],
  planJson: tfPlan,
  workspace: "staging",
});
const tfPayload = adaptersTerraform.buildTerraformPayload(tfOp, {});
const tfMandate = gate.createExecutionMandate(agent.privateKey, tfPayload, {
  delegationChain: [tfGrant],
  ttlSeconds: 60,
});
const tfReplay = adaptersTerraform.wrapTerraformCli(async (args) => {
  if (args[0] === "show") return tfPlan;
  return { ok: true };
}, {
  ...tfOpts,
  resolveMandate: () => tfMandate,
});
await tfReplay({ args: ["apply", "tfplan"], planJson: tfPlan, workspace: "staging" });
let tfReplayReason = "";
try {
  await tfReplay({ args: ["apply", "tfplan"], planJson: tfPlan, workspace: "staging" });
} catch (err) {
  tfReplayReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
}
ok(
  "@cxp-js/adapters/terraform rejects detached-mandate replay",
  tfReplayReason === "mandate_replay_detected"
);

// AWS SDK control-plane probe: allow scoped read/put, deny resource predicate/replay.
const awsBucketArn = "arn:aws:s3:::staging-bucket";
const awsScope = {
  allowed_tools: ["aws.s3.GetObject", "aws.s3.PutObject", "aws.s3.DeleteObject"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 20,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "aws.s3.PutObject": [{ path: "resource", op: "eq", value: awsBucketArn }],
    "aws.s3.DeleteObject": [{ path: "resource", op: "eq", value: awsBucketArn }],
  },
};
const awsGrant = gate.createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: awsScope,
});
const awsOpts = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [awsGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: awsScope,
};
const awsParams = { Bucket: "staging-bucket", Key: "data.json", Body: "hello" };
let awsCalls = 0;
const aws = adaptersAws.wrapAwsRequest(async (call) => {
  awsCalls++;
  return { ok: true, service: call.service, operation: call.operation };
}, awsOpts);
const awsRead = await aws({
  service: "s3",
  operation: "GetObject",
  params: { Bucket: "staging-bucket", Key: "data.json" },
});
const awsPut = await aws({
  service: "s3",
  operation: "PutObject",
  params: awsParams,
  resource: awsBucketArn,
});
let awsDenyReason = "";
let awsDenyReceiptValid = false;
try {
  await aws({
    service: "s3",
    operation: "DeleteObject",
    params: awsParams,
    resource: "arn:aws:s3:::prod-bucket",
  });
} catch (err) {
  awsDenyReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
  awsDenyReceiptValid =
    err instanceof adapters.CxpAdapterDeniedError &&
    gate.verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid === true;
}
ok(
  "@cxp-js/adapters/aws gates reads/mutations and denies resource predicate",
  awsRead?.ok === true &&
    awsPut?.ok === true &&
    awsCalls === 2 &&
    awsDenyReason === "policy_predicate_failed:resource:eq" &&
    awsDenyReceiptValid
);
const awsOp = adaptersAws.parseAwsCall({
  service: "s3",
  operation: "PutObject",
  params: awsParams,
  resource: awsBucketArn,
});
const awsPayload = adaptersAws.buildAwsPayload(awsOp, {});
const awsMandate = gate.createExecutionMandate(agent.privateKey, awsPayload, {
  delegationChain: [awsGrant],
  ttlSeconds: 60,
});
const awsReplay = adaptersAws.wrapAwsRequest(async () => ({ ok: true }), {
  ...awsOpts,
  resolveMandate: () => awsMandate,
});
await awsReplay({
  service: "s3",
  operation: "PutObject",
  params: awsParams,
  resource: awsBucketArn,
});
let awsReplayReason = "";
try {
  await awsReplay({
    service: "s3",
    operation: "PutObject",
    params: awsParams,
    resource: awsBucketArn,
  });
} catch (err) {
  awsReplayReason = err instanceof adapters.CxpAdapterDeniedError ? err.reason : "";
}
ok(
  "@cxp-js/adapters/aws rejects detached-mandate replay",
  awsReplayReason === "mandate_replay_detected"
);

// Proxy transport gate: detached mandate allow, deny predicate, and replay.
const proxyUpstream = createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ ok: true, path: req.url }));
});
await new Promise((resolve) => proxyUpstream.listen(0, "127.0.0.1", resolve));
const proxyUpstreamPort = proxyUpstream.address().port;
const proxyRoute = {
  path: "/v1/refund",
  kind: "raw-json",
  tool: "issue_refund",
  contract: {
    tool: "issue_refund",
    monetary: { path: "amount_usd", scale: 1 },
    predicates: [{ path: "amount_usd", op: "lte", value: 100 }],
  },
};
const signProxy = (args) => {
  const payload = adapters.buildMcpToolCallPayload(proxyRoute.tool, args, {
    rpcId: adaptersProxy.CXP_PROXY_CALL_RPC_ID,
  });
  const mandate = gate.createExecutionMandate(agent.privateKey, payload, {
    delegationChain: [grant],
    ttlSeconds: 60,
  });
  return { mandate, headers: gate.buildCompactMandateHeaders(mandate).headers };
};
const proxyArgs = { amount_usd: 25, env: "staging" };
const signedProxy = signProxy(proxyArgs);
const deniedProxyArgs = { amount_usd: 200, env: "staging" };
const deniedProxy = signProxy(deniedProxyArgs);
const proxyMandates = new Map([
  [signedProxy.headers["X-CXP-Mandate-SHA256"], signedProxy.mandate],
  [deniedProxy.headers["X-CXP-Mandate-SHA256"], deniedProxy.mandate],
]);
const proxyReceipts = [];
const proxy = adaptersProxy.createCxpProxyServer({
  upstreamUrl: `http://127.0.0.1:${proxyUpstreamPort}`,
  routes: [proxyRoute],
  directory,
  gatePrivateKey: gateKey.privateKey,
  agentPrivateKey: agent.privateKey,
  delegationChain: [grant],
  nonceStore: new gate.InMemoryNonceStore(),
  velocityTracker: new gate.InMemoryVelocityTracker(),
  resolveMandate: async (sha) => proxyMandates.get(sha),
  onReceipt: (r) => proxyReceipts.push(r.receipt),
});
await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
const proxyBase = `http://127.0.0.1:${proxy.address().port}`;
const proxyPost = (path, headers, body) =>
  fetch(`${proxyBase}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
const proxyAllowedRes = await proxyPost("/v1/refund", signedProxy.headers, proxyArgs);
const proxyDeniedRes = await proxyPost("/v1/refund", deniedProxy.headers, deniedProxyArgs);
const proxyReplayRes = await proxyPost("/v1/refund", signedProxy.headers, proxyArgs);
ok(
  "@cxp-js/adapters/proxy allows valid detached mandate and rejects replay",
  proxyAllowedRes.status === 200 &&
    proxyAllowedRes.headers.get("x-cxp-decision") === "ALLOW" &&
    proxyDeniedRes.status === 403 &&
    proxyDeniedRes.headers.get("x-cxp-reason") === "policy_predicate_failed:amount_usd:lte" &&
    proxyReplayRes.status === 403 &&
    proxyReplayRes.headers.get("x-cxp-reason") === "mandate_replay_detected" &&
    proxyReceipts.some(
      (receipt) =>
        receipt.body?.decision === "ALLOW" &&
        gate.verifyExecutionReceipt(receipt, gateKey.publicKey).valid === true
    )
);
await new Promise((resolve) => proxy.close(() => resolve()));
await new Promise((resolve) => proxyUpstream.close(() => resolve()));

console.log("  all consumer checks passed");
PROBE
)

log "Asserting both CLIs run from node_modules/.bin"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-gate --help >/dev/null ) || fail "cxp-gate --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-verify --help >/dev/null ) || fail "cxp-verify --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy --help >/dev/null ) || fail "cxp-proxy --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy init --pq compliance --kid check_cli --out key.json >/dev/null ) \
  || fail "cxp-proxy init failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy inspect --key key.json >/dev/null ) \
  || fail "cxp-proxy inspect failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy sign --key key.json --tool issue_refund --args '{"amount_usd":10}' >/dev/null ) \
  || fail "cxp-proxy sign failed"
NPM_DEMO_OUT="$( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy demo --fast --json --no-color )" \
  || fail "cxp-proxy demo failed"
NPM_DEMO_OUT="${NPM_DEMO_OUT}" "${NODE_BIN}" --input-type=module <<'NODEDEMO' \
  || fail "cxp-proxy demo --json output failed allow/deny/verify assertions"
const records = (process.env.NPM_DEMO_OUT ?? "")
  .split("\n")
  .map((line) => line.trim())
  .filter(Boolean)
  .map((line) => JSON.parse(line));
const allowCall = records.find(
  (r) => r.type === "call" && r.decision === "ALLOW" && r.handler_executed === true
);
const denyCalls = records.filter(
  (r) => r.type === "call" && r.decision === "DENY" && r.handler_executed === false && typeof r.reason === "string" && r.reason.length > 0
);
const verify = (label, valid) =>
  records.some((r) => r.type === "verify" && r.label === label && r.valid === valid);
const summary = records.find((r) => r.type === "summary");
const ok =
  allowCall !== undefined &&
  denyCalls.length >= 1 &&
  verify("allow_receipt", true) &&
  verify("deny_receipt", true) &&
  verify("tampered_receipt", false) &&
  summary?.ok === true &&
  summary?.verified === true &&
  summary?.tamper_rejected === true;
if (!ok) {
  console.error("cxp-proxy demo JSON assertions failed:", JSON.stringify(records));
  process.exit(1);
}
NODEDEMO

# ------------------------------------------------------------- python consumer
log "Installing the wheel into a clean offline venv with zero third-party packages"
python3 -m venv "${PY_DIR}/venv"
"${PY_DIR}/venv/bin/python" -m pip install --no-index --no-deps --quiet \
  "${ROOT}"/dist/pypi/*.whl || fail "wheel install failed"

py_consumer() {
  "$@"
}

( cd "${PY_DIR}" && py_consumer "${PY_DIR}/venv/bin/python" - <<'PYPROBE'
import json
import sys
from importlib.metadata import requires
from types import SimpleNamespace

import cxp_gate

ok = lambda label, cond: (print(f"  ok   {label}") if cond else (print(f"  FAIL {label}"), sys.exit(1)))

ok("cxp_gate imports", cxp_gate is not None)
for name in ("create_execution_mandate", "create_delegation_grant", "evaluate_gate",
             "evaluate_tool_gate", "evaluate_tool_gate_async", "InMemoryToolGateStore",
             "verify_execution_receipt", "cosign_execution_mandate",
             "build_merkle_tree", "generate_inclusion_proof", "verify_inclusion_proof",
             "verify_consistency_proof", "verify_tree_head", "verify_sth_with_witnesses",
             "fetch_discovery_document", "verify_execution_receipt_with_discovery",
             "verify_ledger_with_discovery", "verify_webhook_with_discovery",
             "create_redis_stores", "create_postgres_stores",
             "create_adapter_gate", "build_signed_mcp_tool_call",
             "create_claude_mcp_bridge", "protect_claude_tool_loop",
             "wrap_langgraph_tools", "CxpAdapterDeniedError", "is_denied",
             "protect_mcp_server", "GuardConfigurationError",
             "parse_kubernetes_request", "build_kubernetes_payload",
             "wrap_kubernetes_request", "wrap_kubernetes_fetch",
             "wrap_kubernetes_api", "CXP_K8S_CALL_RPC_ID",
             "build_postgres_tool_policy", "build_postgres_payload",
             "evaluate_postgres_query", "wrap_postgres_query",
             "wrap_postgres_client", "CXP_POSTGRES_CALL_RPC_ID",
             "parse_stripe_request", "parse_stripe_body", "stripe_tool_name",
             "build_stripe_monetary_policy", "build_stripe_payload",
             "evaluate_stripe_operation", "wrap_stripe_fetch",
             "wrap_stripe_sink", "CXP_STRIPE_CALL_RPC_ID",
             "hash_terraform_plan", "parse_terraform_cli",
             "build_terraform_payload", "evaluate_terraform_operation",
             "wrap_terraform_cli", "CXP_TERRAFORM_CALL_RPC_ID",
             "DEFAULT_TERRAFORM_TOOL_PREFIX", "TERRAFORM_VERBS",
             "hash_aws_mutation", "parse_aws_call", "build_aws_payload",
             "evaluate_aws_operation", "wrap_aws_request", "wrap_aws_sink",
             "is_aws_mutating_operation", "CXP_AWS_CALL_RPC_ID",
             "DEFAULT_AWS_TOOL_PREFIX",
             "CxpFetchAgent", "build_proxy_tool_policies",
             "create_cxp_fetch_agent", "create_cxp_proxy_server",
             "default_proxy_tool_name", "resolve_detached_mandate",
             "wrap_proxy_fetch", "CXP_PROXY_CALL_RPC_ID",
             "CXP_PROXY_ENDPOINTS"):
    ok(f"cxp_gate.{name} exports", hasattr(cxp_gate, name))

tree = cxp_gate.build_merkle_tree(["aa" * 32, "bb" * 32, "cc" * 32], prehashed=True)
tree2 = cxp_gate.build_merkle_tree(["aa" * 32, "bb" * 32], prehashed=True)
proof = cxp_gate.generate_inclusion_proof(tree, 1, "publish-check")
ok("python merkle inclusion proof verifies",
   cxp_gate.verify_inclusion_proof(proof, expected_root_hash=tree["rootHash"]) is True)
cons = cxp_gate.generate_consistency_proof(tree, 2, "publish-check")
ok("python merkle consistency proof verifies",
   cxp_gate.verify_consistency_proof(
       cons,
       expected_first_root=tree2["rootHash"],
       expected_second_root=tree["rootHash"]) is True)
redis_stores = cxp_gate.create_redis_stores({"url": "redis://127.0.0.1:1/0"})
pg_stores = cxp_gate.create_postgres_stores({"connectionString": "postgres://u:p@127.0.0.1:1/db"})
ok("python distributed stores expose nonce, velocity and tool-gate stores",
   all(k in redis_stores for k in ("nonceStore", "velocityTracker", "toolGateStore"))
   and all(k in pg_stores for k in ("nonceStore", "velocityTracker", "toolGateStore")))

declared = [
    r for r in (requires("cxp-py") or [])
    if not r.lower().startswith("cxp-py") and "extra ==" not in r
]
ok("cxp-py declares zero runtime dependencies", len(declared) == 0)

now = "2026-12-09T12:00:00Z"
human = cxp_gate.generate_key_pair(kid="pc_human")
agent = cxp_gate.generate_key_pair(kid="pc_agent", alg="hybrid-ecdsa-p256-mldsa65")
witness = cxp_gate.generate_key_pair(kid="pc_witness", alg="hybrid-ecdsa-p256-mldsa65")
scope = {
    "allowed_tools": ["issue_refund"], "allowed_envs": ["staging"],
    "max_amount_usd": 100.0, "max_window_spend_usd": 500.0,
    "max_calls_per_window": 5, "window_seconds": 300,
    "require_human_quorum": False,
}
grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
directory = {
    "v": "1.0", "issuer": "https://check.invalid", "updated_at": now,
    "keys": [
        cxp_gate.public_key_to_principal_entry(human["publicKey"], "human"),
        cxp_gate.public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        cxp_gate.public_key_to_principal_entry(witness["publicKey"], "witness"),
    ],
}
payload = {
    "jsonrpc": "2.0", "id": "pc-1", "method": "tools/call",
    "params": {"name": "issue_refund", "arguments": {"amount_usd": 50, "env": "staging"}},
}
allowed = cxp_gate.evaluate_gate(
    payload=payload,
    mandate=cxp_gate.create_execution_mandate(agent["privateKey"], payload, [grant], ts=now),
    directory=directory, gate_private_key=witness["privateKey"], now=now,
)
ok("python hybrid gate allow", allowed["allowed"] is True)
ok("python hybrid receipt verifies",
   cxp_gate.verify_execution_receipt(allowed["receipt"], witness["publicKey"])["valid"] is True)

legacy = cxp_gate.generate_key_pair(kid="pc_legacy", alg="ed25519")
legacy_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=legacy["kid"], scope=scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
legacy_dir = {
    **directory,
    "keys": [directory["keys"][0],
             cxp_gate.public_key_to_principal_entry(legacy["publicKey"], "ai-agent"),
             directory["keys"][2]],
}
denied = cxp_gate.evaluate_gate(
    payload=payload,
    mandate=cxp_gate.create_execution_mandate(legacy["privateKey"], payload, [legacy_grant], ts=now),
    directory=legacy_dir, gate_private_key=witness["privateKey"], now=now,
)
ok("python single-alg machine key denied", denied["allowed"] is False)

adapter_gate = cxp_gate.create_adapter_gate({
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": scope,
    "now": now,
})
adapter_mw = cxp_gate.create_mcp_gate_middleware({
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": scope,
    "now": now,
})
signed_adapter = cxp_gate.build_signed_mcp_tool_call(
    adapter_gate, "issue_refund", {"amount_usd": 50, "env": "staging"},
    rpc_id="pc-adapter-allow",
)
adapter_allowed = adapter_mw.intercept(signed_adapter["payload"])
signed_adapter_denied = cxp_gate.build_signed_mcp_tool_call(
    adapter_gate, "issue_refund", {"amount_usd": 250, "env": "staging"},
    rpc_id="pc-adapter-deny",
)
adapter_denied = adapter_mw.intercept(signed_adapter_denied["payload"])
ok("python adapter gate allows and denies signed calls",
   adapter_allowed["action"] == "forward"
   and adapter_denied["action"] == "deny"
   and adapter_denied["result"]["decision"] == "DENY"
   and adapter_denied["result"]["reason"] == "amount_cap_exceeded"
   and cxp_gate.verify_execution_receipt(
       adapter_denied["result"]["receipt"], witness["publicKey"])["valid"] is True)

tg_config = '{"constraint_set":{"id":"cxp-gate-1","version":"1"},"max_age":{"breakers":10,"key":10,"replay":10,"revocation":10,"velocity":10},"reservation_ttl":30,"side_effect_tools":["refund"],"trusted_issuers":["https://auth.example"]}'
tg_call = '{"arguments":{"amount":50,"currency":"USD","reason":"customer"},"audience":"https://api.example","caller":"agent:1","tool":"refund"}'
tg_view = '{"audience":"https://api.example","call_digest":"f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201","caller":"agent:1","constraints":[{"constraint_type":"exact","path":"arguments.currency","value":"USD"},{"constraint_type":"exact","path":"arguments.reason","value":"customer"},{"constraint_type":"range","max":100,"min":0,"path":"arguments.amount"}],"issuer":"https://auth.example","key_refs":[{"epoch":3,"kid":"k1"}],"limits":[{"id":"call-60","kind":"calls","limit":10,"window_seconds":60},{"extractor":"arguments.amount","id":"spend-300","kind":"spend","limit":500,"unit":"USD","unit_extractor":"arguments.currency","window_seconds":300}],"proof":{"id":"proof-1"},"tools":["refund"],"valid_from":"2026-12-16T00:00:00Z","valid_until":"2026-12-18T00:00:00Z","version":0}'
tg_contract = '{"allowed_paths":["arguments.amount","arguments.currency","arguments.reason"],"constraint_set":{"id":"cxp-gate-1","version":"1"},"contract_id":"refund-v1","extractors":[{"path":"arguments.amount","type":"number"},{"path":"arguments.currency","type":"string"},{"path":"arguments.reason","type":"string"}],"tool":"refund","version":0}'
tg_snapshot = '{"breakers":{"as_of":"2026-12-17T00:00:00Z","complete":true,"entries":[]},"key":{"as_of":"2026-12-17T00:00:00Z","entries":[{"epoch":3,"kid":"k1","not_after":"2027-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z","status":"active"}]},"observed_at":"2026-12-17T00:00:00Z","replay":{"as_of":"2026-12-17T00:00:00Z","complete":true,"proof_id":"proof-1","status":"unseen"},"revocation":{"as_of":"2026-12-17T00:00:00Z","authorization_status":"valid","complete":true},"snapshot_id":"s1","velocity":{"as_of":"2026-12-17T00:00:00Z","store_id":"v1","windows":[{"committed":2,"id":"call-60","kind":"calls","reserved":0},{"committed":150,"id":"spend-300","kind":"spend","reserved":0}]},"version":0}'
tg_kwargs = dict(call=tg_call, view=tg_view, contract=tg_contract, snapshot=tg_snapshot,
                 config=tg_config, evaluation_time="2026-12-17T00:00:00Z")
tg_store = cxp_gate.InMemoryToolGateStore()
tg_first = cxp_gate.evaluate_tool_gate(store=tg_store, **tg_kwargs)
tg_second = cxp_gate.evaluate_tool_gate(store=tg_store, **tg_kwargs)
ok("python tool-gate allow and replay deny",
   tg_first["decision"] == "allow" and tg_second["reason_code"] == "proof_replayed")

adapter_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": scope,
    "now": now,
}

lg_calls = []
def _lg_refund(args):
    lg_calls.append(args)
    return {"ok": True}

lg_wrapped = cxp_gate.wrap_langgraph_tool(
    _lg_refund, adapter_options, tool_name="issue_refund"
)
lg_allowed = lg_wrapped({"amount_usd": 40, "env": "staging"})
lg_denied = False
try:
    lg_wrapped({"amount_usd": 5000, "env": "staging"})
except cxp_gate.CxpAdapterDeniedError as err:
    lg_denied = (
        err.reason == "amount_cap_exceeded"
        and cxp_gate.verify_execution_receipt(err.receipt, witness["publicKey"])["valid"] is True
    )
ok("python langgraph adapter allows and denies with verified receipt",
   lg_allowed == {"ok": True} and len(lg_calls) == 1 and lg_denied)

crew_gate = cxp_gate.create_adapter_gate(adapter_options)
try:
    cxp_gate.protect_crewai_agent(crew_gate)
    raise AssertionError("expected fail-closed RuntimeError without crewai hooks")
except RuntimeError:
    pass
with cxp_gate.bind(crew_gate, register_hooks=False):
    crew_ctx_ok = SimpleNamespace(
        tool_name="issue_refund", tool_input={"amount_usd": 40, "env": "staging"}
    )
    crew_ok = cxp_gate.before_tool_call(crew_ctx_ok) is None
    cxp_gate.after_tool_call(crew_ctx_ok)
    crew_batch = cxp_gate.get_receipt_batch()
    crew_ctx_deny = SimpleNamespace(
        tool_name="issue_refund", tool_input={"amount_usd": 5000, "env": "staging"}
    )
    crew_deny = cxp_gate.before_tool_call(crew_ctx_deny) is False
ok("python crewai hooks allow, deny and batch a verifiable receipt",
   crew_ok and crew_deny and len(crew_batch) == 1
   and cxp_gate.verify_execution_receipt(crew_batch[0], witness["publicKey"])["valid"] is True)

class _PublishTool:
    name = "issue_refund"

    def on_invoke_tool(self, ctx, args):
        return {"ok": True}

wrapped_publish = cxp_gate.wrap_openai_agents_tool(_PublishTool(), adapter_options)
oai_allowed = wrapped_publish.on_invoke_tool({}, json.dumps({"amount_usd": 40, "env": "staging"}))
oai_denied = False
try:
    wrapped_publish.on_invoke_tool({}, json.dumps({"amount_usd": 5000, "env": "staging"}))
except cxp_gate.CxpAdapterDeniedError as err:
    oai_denied = (
        err.reason == "amount_cap_exceeded"
        and cxp_gate.verify_execution_receipt(err.receipt, witness["publicKey"])["valid"] is True
    )
ok("python openai_agents wrapper allows and denies with verified receipt",
   oai_allowed == {"ok": True} and oai_denied)

@cxp_gate.protect_function_tool(adapter_options, name="issue_refund")
def _publish_fn(ctx, args):
    return {"ok": True}

fn_denied = False
try:
    _publish_fn({}, {"amount_usd": 5000, "env": "staging"})
except cxp_gate.CxpAdapterDeniedError:
    fn_denied = True
ok("python protect_function_tool blocks escalation", fn_denied)

class _PublishHandoff:
    target_name = "billing_agent"

    def on_invoke(self, ctx, args):
        return {"switched": True}

handoff_widening = False
try:
    cxp_gate.protect_openai_agents_handoff(
        _PublishHandoff(),
        adapter_options,
        child_scope={**scope, "allowed_tools": ["issue_refund", "delete_database"]},
        child_kid="pc_child",
    )
except ValueError as err:
    handoff_widening = "delegation_widening_violation" in str(err)
ok("python openai_agents handoff rejects widening", handoff_widening)

k8s_scope = {
    "allowed_tools": ["k8s.get", "k8s.delete"], "allowed_envs": ["prod"],
    "max_amount_usd": 0, "max_window_spend_usd": 0,
    "max_calls_per_window": 10, "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "k8s.delete": [{"path": "resource", "op": "eq", "value": "deployments"}],
    },
}
k8s_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=k8s_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
k8s_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [k8s_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": k8s_scope,
    "now": now,
}
k8s_upstream = []
k8s_req = cxp_gate.wrap_kubernetes_request(
    lambda config: (k8s_upstream.append(config) or {"ok": True}), k8s_options,
)
k8s_allowed = k8s_req(
    {"method": "GET", "path": "/apis/apps/v1/namespaces/prod/deployments/web"}
)
k8s_denied = False
try:
    k8s_req(
        {"method": "DELETE", "path": "/api/v1/namespaces/prod/secrets/db-password"}
    )
except cxp_gate.CxpAdapterDeniedError as err:
    k8s_denied = (
        err.reason == "policy_predicate_failed:resource:eq"
        and cxp_gate.verify_execution_receipt(
            err.receipt, witness["publicKey"])["valid"] is True
    )
ok("python k8s adapter allows scoped get and denies disallowed resource fail-closed",
   k8s_allowed == {"ok": True} and len(k8s_upstream) == 1 and k8s_denied)

k8s_delete = {
    "method": "DELETE",
    "path": "/apis/apps/v1/namespaces/prod/deployments/web",
}
k8s_op = cxp_gate.parse_kubernetes_request(k8s_delete)
k8s_payload = cxp_gate.build_kubernetes_payload(k8s_op)
k8s_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], k8s_payload, [k8s_grant], ts=now,
)
k8s_replay = cxp_gate.wrap_kubernetes_request(
    lambda config: {"ok": True},
    {**k8s_options, "resolveMandate": lambda request, op: k8s_mandate},
)
k8s_replay(k8s_delete)
k8s_replay_reason = ""
try:
    k8s_replay(k8s_delete)
except cxp_gate.CxpAdapterDeniedError as err:
    k8s_replay_reason = err.reason
ok("python k8s adapter rejects detached-mandate replay",
   k8s_replay_reason == "mandate_replay_detected")

pg_scope = {
    "allowed_tools": ["postgres.query"], "allowed_envs": ["default"],
    "max_amount_usd": 0, "max_window_spend_usd": 0,
    "max_calls_per_window": 10, "window_seconds": 300,
    "require_human_quorum": False,
}
pg_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=pg_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
pg_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [pg_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": pg_scope,
    "allowSql": "read",
    "now": now,
}
pg_calls = []
pg_query = cxp_gate.wrap_postgres_query(
    lambda sql, params=None: (pg_calls.append(sql) or {"rows": []}), pg_options,
)
pg_allowed = pg_query("SELECT 1")
pg_denied = False
try:
    pg_query("DROP TABLE users")
except cxp_gate.CxpAdapterDeniedError as err:
    pg_denied = (
        err.reason.startswith("policy_predicate_failed:sql:")
        and cxp_gate.verify_execution_receipt(
            err.receipt, witness["publicKey"])["valid"] is True
    )
ok("python postgres adapter allows select and denies ddl fail-closed",
   pg_allowed == {"rows": []} and len(pg_calls) == 1 and pg_denied)

pg_payload = cxp_gate.build_postgres_payload({"sql": "SELECT 1", "params": []})
pg_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], pg_payload, [pg_grant], ts=now,
)
pg_replay = cxp_gate.wrap_postgres_query(
    lambda sql, params=None: {"rows": []},
    {**pg_options, "resolveMandate": lambda call: pg_mandate},
)
pg_replay("SELECT 1")
pg_replay_reason = ""
try:
    pg_replay("SELECT 1")
except cxp_gate.CxpAdapterDeniedError as err:
    pg_replay_reason = err.reason
ok("python postgres adapter rejects detached-mandate replay",
   pg_replay_reason == "mandate_replay_detected")

stripe_scope = {
    "allowed_tools": ["stripe.charges.create"], "allowed_envs": ["default"],
    "max_amount_usd": 100, "max_window_spend_usd": 150,
    "max_calls_per_window": 10, "window_seconds": 300,
    "require_human_quorum": False,
}
stripe_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=stripe_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
stripe_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [stripe_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": stripe_scope,
    "now": now,
}
stripe_calls = []
stripe_fetch = cxp_gate.wrap_stripe_fetch(
    lambda input_value, init=None: (stripe_calls.append(input_value) or {"ok": True}),
    stripe_options,
)
stripe_url = "https://api.stripe.example.com/v1/charges"
stripe_allowed = stripe_fetch(
    stripe_url, {"method": "POST", "body": {"amount": 8000, "currency": "usd"}}
)
stripe_denied = False
try:
    stripe_fetch(
        stripe_url, {"method": "POST", "body": {"amount": 8000, "currency": "usd"}}
    )
except cxp_gate.CxpAdapterDeniedError as err:
    stripe_denied = (
        err.reason == "velocity_spend_cap_exceeded"
        and cxp_gate.verify_execution_receipt(
            err.receipt, witness["publicKey"])["valid"] is True
    )
ok("python stripe adapter enforces velocity spend cap fail-closed",
   stripe_allowed == {"ok": True} and len(stripe_calls) == 1 and stripe_denied)

stripe_op = cxp_gate.parse_stripe_request({
    "method": "POST",
    "path": "/v1/charges",
    "body": {"amount": 1000, "currency": "usd"},
})
stripe_payload = cxp_gate.build_stripe_payload(stripe_op)
stripe_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], stripe_payload, [stripe_grant], ts=now,
)
stripe_replay = cxp_gate.wrap_stripe_fetch(
    lambda input_value, init=None: {"ok": True},
    {**stripe_options, "resolveMandate": lambda request, op: stripe_mandate},
)
stripe_replay(
    stripe_url, {"method": "POST", "body": {"amount": 1000, "currency": "usd"}}
)
stripe_replay_reason = ""
try:
    stripe_replay(
        stripe_url, {"method": "POST", "body": {"amount": 1000, "currency": "usd"}}
    )
except cxp_gate.CxpAdapterDeniedError as err:
    stripe_replay_reason = err.reason
ok("python stripe adapter rejects detached-mandate replay",
   stripe_replay_reason == "mandate_replay_detected")

tf_scope = {
    "allowed_tools": ["terraform.plan", "terraform.apply", "terraform.destroy"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0, "max_window_spend_usd": 0,
    "max_calls_per_window": 20, "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "terraform.destroy": [{"path": "workspace", "op": "eq", "value": "staging"}]
    },
}
tf_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=tf_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
tf_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [tf_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": tf_scope,
    "now": now,
}
tf_plan = {
    "format_version": "1.2",
    "resource_changes": [
        {"address": "aws_s3_bucket.data", "type": "aws_s3_bucket",
         "change": {"actions": ["create"]}}
    ],
}
tf_calls = []
def tf_runner(args):
    if args[0] == "show":
        return tf_plan
    tf_calls.append(list(args))
    return {"exitCode": 0, "args": list(args)}
terraform = cxp_gate.wrap_terraform_cli(tf_runner, tf_options)
tf_plan_result = terraform(["plan", "-out=tfplan", "-workspace=staging"])
tf_apply_result = terraform(
    {"args": ["apply", "tfplan"], "planJson": tf_plan, "workspace": "staging"}
)
tf_deny_reason = ""
tf_deny_receipt_valid = False
try:
    terraform(["destroy", "-workspace=prod"])
except cxp_gate.CxpAdapterDeniedError as err:
    tf_deny_reason = err.reason
    tf_deny_receipt_valid = cxp_gate.verify_execution_receipt(
        err.receipt, witness["publicKey"])["valid"] is True
ok("python terraform adapter gates plan/apply and denies destroy outside workspace",
   tf_plan_result["exitCode"] == 0 and tf_apply_result["exitCode"] == 0
   and len(tf_calls) == 2 and tf_deny_reason == "policy_predicate_failed:workspace:eq"
   and tf_deny_receipt_valid)

tf_op = cxp_gate.parse_terraform_cli({
    "args": ["apply", "tfplan"], "planJson": tf_plan, "workspace": "staging",
})
tf_payload = cxp_gate.build_terraform_payload(tf_op)
tf_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], tf_payload, [tf_grant], ttl_seconds=60, ts=now,
)
tf_replay = cxp_gate.wrap_terraform_cli(
    lambda args: tf_plan if args[0] == "show" else {"ok": True},
    {**tf_options, "resolveMandate": lambda call, op: tf_mandate},
)
tf_replay({"args": ["apply", "tfplan"], "planJson": tf_plan, "workspace": "staging"})
tf_replay_reason = ""
try:
    tf_replay({"args": ["apply", "tfplan"], "planJson": tf_plan, "workspace": "staging"})
except cxp_gate.CxpAdapterDeniedError as err:
    tf_replay_reason = err.reason
ok("python terraform adapter rejects detached-mandate replay",
   tf_replay_reason == "mandate_replay_detected")

aws_bucket_arn = "arn:aws:s3:::staging-bucket"
aws_scope = {
    "allowed_tools": ["aws.s3.GetObject", "aws.s3.PutObject", "aws.s3.DeleteObject"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0, "max_window_spend_usd": 0,
    "max_calls_per_window": 20, "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "aws.s3.PutObject": [{"path": "resource", "op": "eq", "value": aws_bucket_arn}],
        "aws.s3.DeleteObject": [{"path": "resource", "op": "eq", "value": aws_bucket_arn}],
    },
}
aws_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=aws_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
aws_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [aws_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": aws_scope,
    "now": now,
}
aws_params = {"Bucket": "staging-bucket", "Key": "data.json", "Body": "hello"}
aws_calls = []
def aws_runner(call):
    aws_calls.append(call)
    return {"ok": True, "service": call["service"], "operation": call["operation"]}
aws = cxp_gate.wrap_aws_request(aws_runner, aws_options)
aws_read = aws({"service": "s3", "operation": "GetObject",
                "params": {"Bucket": "staging-bucket", "Key": "data.json"}})
aws_put = aws({"service": "s3", "operation": "PutObject",
               "params": aws_params, "resource": aws_bucket_arn})
aws_deny_reason = ""
aws_deny_receipt_valid = False
try:
    aws({"service": "s3", "operation": "DeleteObject",
         "params": aws_params, "resource": "arn:aws:s3:::prod-bucket"})
except cxp_gate.CxpAdapterDeniedError as err:
    aws_deny_reason = err.reason
    aws_deny_receipt_valid = cxp_gate.verify_execution_receipt(
        err.receipt, witness["publicKey"])["valid"] is True
ok("python aws adapter gates reads/mutations and denies resource predicate",
   aws_read["ok"] is True and aws_put["ok"] is True
   and len(aws_calls) == 2
   and aws_deny_reason == "policy_predicate_failed:resource:eq"
   and aws_deny_receipt_valid)

aws_op = cxp_gate.parse_aws_call({
    "service": "s3", "operation": "PutObject",
    "params": aws_params, "resource": aws_bucket_arn,
})
aws_payload = cxp_gate.build_aws_payload(aws_op)
aws_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], aws_payload, [aws_grant], ttl_seconds=60, ts=now,
)
aws_replay = cxp_gate.wrap_aws_request(
    lambda call: {"ok": True},
    {**aws_options, "resolveMandate": lambda call, op: aws_mandate},
)
aws_replay({"service": "s3", "operation": "PutObject",
            "params": aws_params, "resource": aws_bucket_arn})
aws_replay_reason = ""
try:
    aws_replay({"service": "s3", "operation": "PutObject",
                "params": aws_params, "resource": aws_bucket_arn})
except cxp_gate.CxpAdapterDeniedError as err:
    aws_replay_reason = err.reason
ok("python aws adapter rejects detached-mandate replay",
   aws_replay_reason == "mandate_replay_detected")

proxy_scope = {
    "allowed_tools": ["refund"], "allowed_envs": ["default", "unspecified"],
    "max_amount_usd": 100.0, "max_window_spend_usd": 500.0,
    "max_calls_per_window": 5, "window_seconds": 300,
    "require_human_quorum": False,
}
proxy_grant = cxp_gate.create_delegation_grant(
    human["privateKey"], subject_kid=agent["kid"], scope=proxy_scope,
    not_before="2026-12-09T00:00:00Z", expires_at="2026-12-10T00:00:00Z",
)
proxy_route = {
    "path": "/v1/refund", "kind": "raw-json", "tool": "refund",
    "contract": {
        "tool": "refund", "monetary": {"path": "amount_usd", "scale": 1},
        "predicates": [{"path": "amount_usd", "op": "lte", "value": 100}],
    },
}
proxy_options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [proxy_grant],
    "directory": directory,
    "gatePrivateKey": witness["privateKey"],
    "defaultScope": proxy_scope,
    "nonceStore": cxp_gate.InMemoryNonceStore(),
    "velocityTracker": cxp_gate.InMemoryVelocityTracker(),
    "now": now,
}
proxy_calls = []
proxy_fetch = cxp_gate.wrap_proxy_fetch(
    lambda input_value, init=None: (proxy_calls.append((input_value, init)) or {"ok": True}),
    proxy_options,
    routes=[proxy_route],
)
proxy_allowed = proxy_fetch(
    "https://api.example.test/v1/refund",
    {"method": "POST", "headers": {"content-type": "application/json"},
     "body": '{"amount_usd":40}'},
)
proxy_denied = False
proxy_denied_receipt_valid = False
try:
    proxy_fetch(
        "https://api.example.test/v1/refund",
        {"method": "POST", "headers": {"content-type": "application/json"},
         "body": '{"amount_usd":400}'},
    )
except cxp_gate.CxpAdapterDeniedError as err:
    proxy_denied = err.reason == "policy_predicate_failed:amount_usd:lte"
    proxy_denied_receipt_valid = cxp_gate.verify_execution_receipt(
        err.receipt, witness["publicKey"])["valid"] is True
ok("python proxy adapter allows and denies fail-closed with verified receipt",
   proxy_allowed == {"ok": True} and len(proxy_calls) == 1
   and proxy_denied and proxy_denied_receipt_valid)

proxy_payload = cxp_gate.build_mcp_tool_call_payload(
    "refund", {"amount_usd": 40}, rpc_id=cxp_gate.CXP_PROXY_CALL_RPC_ID,
)
proxy_mandate = cxp_gate.create_execution_mandate(
    agent["privateKey"], proxy_payload, [proxy_grant], ttl_seconds=60, ts=now,
)
proxy_headers = cxp_gate.build_compact_mandate_headers(proxy_mandate)["headers"]
resolved = cxp_gate.resolve_detached_mandate(
    {"headers": proxy_headers},
    lambda sha: proxy_mandate if sha == proxy_headers["X-CXP-Mandate-SHA256"] else None,
)
proxy_replay = cxp_gate.wrap_proxy_fetch(
    lambda input_value, init=None: {"ok": True},
    {
        **proxy_options,
        "resolveMandate": lambda sha: (
            proxy_mandate if sha == proxy_headers["X-CXP-Mandate-SHA256"] else None
        ),
    },
    routes=[proxy_route],
)
proxy_replay_call = lambda: proxy_replay(
    "https://api.example.test/v1/refund",
    {"method": "POST",
     "headers": {**proxy_headers, "content-type": "application/json"},
     "body": '{"amount_usd":40}'},
)
proxy_replay_call()
proxy_replay_reason = ""
try:
    proxy_replay_call()
except cxp_gate.CxpAdapterDeniedError as err:
    proxy_replay_reason = err.reason
ok("python proxy adapter rejects detached-mandate replay",
   resolved.get("mandate") is not None
   and proxy_replay_reason == "mandate_replay_detected")

proxy_server = cxp_gate.create_cxp_proxy_server({
    **proxy_options,
    "upstreamUrl": "http://127.0.0.1:1",
    "routes": [proxy_route],
})
proxy_server.server_close()
ok("python proxy server constructs fail-closed", hasattr(proxy_server, "server_address"))

print("  all python consumer checks passed")
PYPROBE
)
( cd "${PY_DIR}" && py_consumer "${PY_DIR}/venv/bin/cxp-verify" --help >/dev/null ) || fail "cxp-verify --help failed"
PY_DEMO_OUT="$( cd "${PY_DIR}" && py_consumer "${PY_DIR}/venv/bin/cxp" demo --fast --json --no-color )" \
  || fail "cxp demo failed"
PY_DEMO_OUT="${PY_DEMO_OUT}" "${PY_DIR}/venv/bin/python" - <<'PYDEMO' \
  || fail "cxp demo --json output failed allow/deny/verify assertions"
import json
import os
import sys

records = [json.loads(line) for line in os.environ.get("PY_DEMO_OUT", "").splitlines() if line.strip()]
allow_calls = [
    r for r in records
    if r.get("type") == "call" and r.get("decision") == "ALLOW" and r.get("handler_executed") is True
]
deny_calls = [
    r for r in records
    if r.get("type") == "call"
    and r.get("decision") == "DENY"
    and r.get("handler_executed") is False
    and isinstance(r.get("reason"), str)
    and bool(r.get("reason"))
]
def verify(label, valid):
    return any(
        r.get("type") == "verify" and r.get("label") == label and r.get("valid") is valid
        for r in records
    )
summary = next((r for r in records if r.get("type") == "summary"), None)
ok = (
    bool(allow_calls)
    and bool(deny_calls)
    and verify("allow_receipt", True)
    and verify("deny_receipt", True)
    and verify("tampered_receipt", False)
    and summary is not None
    and summary.get("ok") is True
    and summary.get("verified") is True
    and summary.get("tamper_rejected") is True
)
if not ok:
    print("cxp demo JSON assertions failed: " + json.dumps(records), file=sys.stderr)
    sys.exit(1)
PYDEMO

log "Executing documentation snippets in a clean consumer directory"
( cd "${PY_DIR}" && py_consumer env CXP_DOC_PYTHON="${PY_DIR}/venv/bin/python" CXP_DOC_PYTHONPATH="" CXP_DOC_NODE="${NODE_BIN}" "${ROOT}/scripts/check-docs-snippets.sh" ) \
  || fail "documentation snippet check failed"

rm -rf "${SCRATCH}"
log "Publish check passed: 8 tarballs + wheel install and work from a clean consumer"
