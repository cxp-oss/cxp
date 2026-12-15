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
#   2. Bare-specifier resolution works for all five packages, including the
#      `@cxp-js/sign/ml-dsa-65` subpath export.
#   3. A hybrid ECDSA P-256 + ML-DSA-65 sign/verify round-trip returns true.
#   4. A gate evaluation produces an execution receipt that verifies.
#   5. `npm ls --omit=dev` lists no dependency outside the @cxp-js scope.
#   6. Both CLIs run from node_modules/.bin.
#   7. The wheel installs into a fresh venv and `cxp_gate` imports and gates.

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
[ "${#TARBALLS[@]}" -eq 5 ] || fail "expected 5 tarballs in dist/npm, found ${#TARBALLS[@]}"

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
import * as verify from "@cxp-js/verify";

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
ok("@cxp-js/gate resolves", typeof gate.evaluateGate === "function");
ok("@cxp-js/verify resolves", typeof verify.verifyExecutionReceiptWithDiscovery === "function");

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

console.log("  all consumer checks passed");
PROBE
)

log "Asserting both CLIs run from node_modules/.bin"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-gate --help >/dev/null ) || fail "cxp-gate --help failed"
( cd "${NPM_DIR}" && ./node_modules/.bin/cxp-verify --help >/dev/null ) || fail "cxp-verify --help failed"

# ------------------------------------------------------------- python consumer
log "Installing the wheel into a fresh venv"
# `--system-site-packages` so the wheel's single declared dependency
# (`cryptography`) resolves from the host without a network fetch; `--no-index`
# guarantees the check cannot silently pull anything else from PyPI.
python3 -m venv --system-site-packages "${PY_DIR}/venv"
"${PY_DIR}/venv/bin/python" -m pip install --no-index --quiet \
  "${ROOT}"/dist/pypi/*.whl || fail "wheel install failed"

( cd "${PY_DIR}" && "${PY_DIR}/venv/bin/python" - <<'PYPROBE'
import sys
from importlib.metadata import requires

import cxp_gate

ok = lambda label, cond: (print(f"  ok   {label}") if cond else (print(f"  FAIL {label}"), sys.exit(1)))

ok("cxp_gate imports", cxp_gate is not None)
for name in ("create_execution_mandate", "create_delegation_grant", "evaluate_gate", "verify_execution_receipt"):
    ok(f"cxp_gate.{name} exports", hasattr(cxp_gate, name))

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

print("  all python consumer checks passed")
PYPROBE
)

rm -rf "${SCRATCH}"
log "Publish check passed: 5 tarballs + wheel install and work from a clean consumer"
