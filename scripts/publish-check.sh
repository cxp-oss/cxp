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
import * as adaptersClaude from "@cxp-js/adapters/claude";
import * as adaptersLangGraph from "@cxp-js/adapters/langgraph";
import * as adaptersHandoff from "@cxp-js/adapters/handoff";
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
    typeof adaptersClaude.createClaudeToolLoop === "function" &&
    typeof adaptersLangGraph.createLangGraphToolNode === "function" &&
    typeof adaptersHandoff.attenuateSubAgentHandoff === "function"
);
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

console.log("  all consumer checks passed");
PROBE
)

log "Asserting both CLIs run from node_modules/.bin"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-gate --help >/dev/null ) || fail "cxp-gate --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-verify --help >/dev/null ) || fail "cxp-verify --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-proxy --help >/dev/null ) || fail "cxp-proxy --help failed"

# ------------------------------------------------------------- python consumer
log "Installing the wheel into a fresh venv"
# The wheel's single declared dependency (`cryptography`) must resolve without
# a network fetch. Prefer the host interpreter via `--system-site-packages`; if
# the host lacks the declared version, reuse an existing repository virtualenv
# as an offline dependency-only PYTHONPATH. `--no-index` guarantees the check
# can never silently pull anything from PyPI.
CRYPTO_REQ="$(python3 - "${ROOT}/packages/python/pyproject.toml" <<'PY'
import sys, tomllib
data = tomllib.load(open(sys.argv[1], "rb"))
print(next(d for d in data["project"]["dependencies"] if d.lower().startswith("cryptography")))
PY
)" || fail "could not read the cryptography requirement from pyproject.toml"

crypto_satisfies() {
  "$1" - "${CRYPTO_REQ}" <<'PY' >/dev/null 2>&1
import re, sys
from importlib.metadata import version

try:
    import cryptography.hazmat.primitives.asymmetric.mldsa  # noqa: F401
except Exception:
    sys.exit(1)

req = sys.argv[1]
match = re.search(r">=\s*([0-9][0-9.]*)", req)
if not match:
    sys.exit(1)
want = tuple(int(p) for p in match.group(1).split("."))
got_parts = [int(p) for p in re.findall(r"\d+", version("cryptography"))]
got = tuple((got_parts + [0] * len(want))[: len(want)])
sys.exit(0 if got >= want else 1)
PY
}

PY_DEPS_PATH=""
if ! crypto_satisfies python3; then
  for candidate in "${CXP_PUBLISH_PYTHON:-}" "${ROOT}/packages/python/.venv/bin/python" "${ROOT}/.venv/bin/python"; do
    [ -n "${candidate}" ] && [ -x "${candidate}" ] || continue
    if crypto_satisfies "${candidate}"; then
      PY_DEPS_PATH="$("${candidate}" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
      break
    fi
  done
  [ -n "${PY_DEPS_PATH}" ] || fail "host lacks ${CRYPTO_REQ}; install it or point CXP_PUBLISH_PYTHON at an interpreter that has it"
fi

py_consumer() {
  if [ -n "${PY_DEPS_PATH}" ]; then
    PYTHONPATH="${PY_DEPS_PATH}${PYTHONPATH:+:${PYTHONPATH}}" "$@"
  else
    "$@"
  fi
}

python3 -m venv --system-site-packages "${PY_DIR}/venv"
if [ -n "${PY_DEPS_PATH}" ]; then
  log "Using offline cryptography dependency from ${PY_DEPS_PATH}"
  py_consumer "${PY_DIR}/venv/bin/python" -c 'import cryptography; import cryptography.hazmat.primitives.asymmetric.mldsa' \
    >/dev/null 2>&1 || fail "offline cryptography from ${PY_DEPS_PATH} is incompatible with this Python"
fi
py_consumer "${PY_DIR}/venv/bin/python" -m pip install --no-index --quiet \
  "${ROOT}"/dist/pypi/*.whl || fail "wheel install failed"

( cd "${PY_DIR}" && py_consumer "${PY_DIR}/venv/bin/python" - <<'PYPROBE'
import sys
from importlib.metadata import requires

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
             "protect_mcp_server", "GuardConfigurationError"):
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

declared = [r for r in (requires("cxp-py") or []) if not r.lower().startswith("cxp-py")]
ok("only cryptography is declared as a runtime dependency",
   all("cryptography" in r for r in declared) and len(declared) == 1)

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

print("  all python consumer checks passed")
PYPROBE
)
( cd "${PY_DIR}" && py_consumer "${PY_DIR}/venv/bin/cxp-verify" --help >/dev/null ) || fail "cxp-verify --help failed"

rm -rf "${SCRATCH}"
log "Publish check passed: 8 tarballs + wheel install and work from a clean consumer"
