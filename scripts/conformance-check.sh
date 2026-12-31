#!/usr/bin/env bash
# Cross-runtime conformance check.
#
# Proves the TypeScript and Python reference implementations agree on
# canonical bytes and SHA-256 digests for every shared vector under
# specs/kat/*.json, and that both reject the deliberately wrong vector in
# specs/conformance/negative-canonical.json.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="${NODE_BIN:-node}"
[ -x "${NODE_BIN}" ] || NODE_BIN="$(command -v node)"

if [ -n "${PYTHON_BIN:-}" ]; then
  PY_BIN="${PYTHON_BIN}"
elif [ -x "${ROOT}/packages/python/.venv/bin/python" ]; then
  PY_BIN="${ROOT}/packages/python/.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2; exit 1; }

TMP_TS="$(mktemp)"
TMP_PY="$(mktemp)"
trap 'rm -f "${TMP_TS}" "${TMP_PY}"' EXIT

log "Computing canonical bytes and SHA-256 in TypeScript"
( cd "${ROOT}" && "${NODE_BIN}" --input-type=module -e '
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { canonicalize, canonicalizeToBytes } from "./packages/canonicalize/src/index.ts";

const vectors = [];
for (const file of readdirSync("specs/kat").filter((f) => f.endsWith(".json")).sort()) {
  vectors.push(JSON.parse(readFileSync(join("specs/kat", file), "utf8")));
}
vectors.push(JSON.parse(readFileSync("specs/conformance/negative-canonical.json", "utf8")));

const out = {};
for (const doc of vectors) {
  const canonical = canonicalize(doc.payload);
  const sha = createHash("sha256").update(canonicalizeToBytes(doc.payload)).digest("hex");
  out[doc.id] = { canonical, sha };
}
process.stdout.write(JSON.stringify(out));
' > "${TMP_TS}" )

log "Computing canonical bytes and SHA-256 in Python"
( cd "${ROOT}" && PYTHONPATH="${ROOT}/packages/python" "${PY_BIN}" - <<'PY' > "${TMP_PY}"
import json
from pathlib import Path
from cxp_gate import canonicalize, canonicalize_to_bytes, sha256_hex

root = Path.cwd()
vectors = [
    json.loads(p.read_text(encoding="utf-8"))
    for p in sorted((root / "specs" / "kat").glob("*.json"))
]
vectors.append(
    json.loads(
        (root / "specs" / "conformance" / "negative-canonical.json").read_text(encoding="utf-8")
    )
)

out = {}
for doc in vectors:
    out[doc["id"]] = {
        "canonical": canonicalize(doc["payload"]),
        "sha": sha256_hex(canonicalize_to_bytes(doc["payload"])),
    }
print(json.dumps(out))
PY
)

log "Comparing TypeScript and Python outputs against vectors"
"${PY_BIN}" - "${TMP_TS}" "${TMP_PY}" "${ROOT}" <<'PY'
import json
import pathlib
import sys

ts = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
py = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
root = pathlib.Path(sys.argv[3])

errors = []
kat_ids = []
for path in sorted((root / "specs" / "kat").glob("*.json")):
    doc = json.loads(path.read_text(encoding="utf-8"))
    vid = doc["id"]
    kat_ids.append(vid)
    expected_canonical = doc["expected"]["canonical_payload"]
    expected_sha = doc["expected"]["payload_sha256"]
    for name, impl in (("typescript", ts), ("python", py)):
        if vid not in impl:
            errors.append(f"{vid}: missing from {name} output")
            continue
        if impl[vid]["canonical"] != expected_canonical:
            errors.append(f"{vid}: {name} canonical bytes differ from expected")
        if impl[vid]["sha"] != expected_sha:
            errors.append(f"{vid}: {name} payload_sha256 differs from expected")
    if ts.get(vid) != py.get(vid):
        errors.append(f"{vid}: typescript and python canonical/hash disagree")

neg_doc = json.loads(
    (root / "specs" / "conformance" / "negative-canonical.json").read_text(encoding="utf-8")
)
neg_id = neg_doc["id"]
for name, impl in (("typescript", ts), ("python", py)):
    if neg_id not in impl:
        errors.append(f"{neg_id}: missing from {name} output")
        continue
    if impl[neg_id]["canonical"] == neg_doc["expected"]["canonical_payload"]:
        errors.append(f"{neg_id}: {name} did not reject expected canonical bytes")
    if impl[neg_id]["sha"] == neg_doc["expected"]["payload_sha256"]:
        errors.append(f"{neg_id}: {name} did not reject expected payload hash")
if ts.get(neg_id) != py.get(neg_id):
    errors.append(f"{neg_id}: typescript and python canonical/hash disagree")

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {len(kat_ids)} shared KAT vectors agree across TypeScript and Python; negative vector rejected by both")
PY
