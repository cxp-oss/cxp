#!/usr/bin/env bash
# Execute documentation code snippets tagged `cxp-snippet` in fenced code blocks.
#
# Every block whose info string contains `cxp-snippet` (e.g. ```python cxp-snippet)
# in README.md and every packages/**/*.md file is extracted and run in an
# isolated temporary directory, so snippets cannot depend on repository-relative
# paths or leftover cwd state. Supported languages: python, ts (and js).
#
# Environment:
#   CXP_DOC_PYTHON     interpreter used to run python snippets
#   CXP_DOC_PYTHONPATH PYTHONPATH for python snippets (default: packages/python)
#   CXP_DOC_NODE       runtime used to run ts/js snippets (default: node on PATH)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -n "${CXP_DOC_PYTHON:-}" ]; then
  PY_BIN="${CXP_DOC_PYTHON}"
elif [ -x "${ROOT}/packages/python/.venv/bin/python" ]; then
  PY_BIN="${ROOT}/packages/python/.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi

if [ "${CXP_DOC_PYTHONPATH+x}" = "x" ]; then
  DOC_PYTHONPATH="${CXP_DOC_PYTHONPATH}"
else
  DOC_PYTHONPATH="${ROOT}/packages/python"
fi

if [ -n "${CXP_DOC_NODE:-}" ]; then
  NODE_BIN="${CXP_DOC_NODE}"
else
  NODE_BIN="$(command -v node)"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
SNIPPETS_DIR="${TMP_DIR}/snippets"
MANIFEST="${TMP_DIR}/manifest.tsv"
mkdir -p "${SNIPPETS_DIR}"

# Extract tagged fences into individual files and record lang/path/location.
python3 - "${ROOT}" "${SNIPPETS_DIR}" "${MANIFEST}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
manifest = pathlib.Path(sys.argv[3])

candidates = []
root_readme = root / "README.md"
if root_readme.exists():
    candidates.append(root_readme)
public_readme = root / "scripts" / "public" / "README.md"
if public_readme.exists():
    candidates.append(public_readme)
excluded = {"node_modules", "dist", "__pycache__", ".venv", "venv", "build"}
for path in sorted(root.glob("packages/**/*.md")):
    if any(part in excluded for part in path.parts):
        continue
    if path not in candidates:
        candidates.append(path)

rows = []
counter = 0
for readme in candidates:
    rel = readme.relative_to(root).as_posix()
    lines = readme.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        match = re.match(r"^(\s*)(`{3,}|~{3,})\s*(.*)$", line)
        if not match:
            i += 1
            continue
        marker = match.group(2)
        info = match.group(3).strip()
        fence_start = i + 1
        i += 1
        body = []
        while i < len(lines) and not re.match(rf"^\s*{re.escape(marker[0])}{{{len(marker)},}}\s*$", lines[i]):
            body.append(lines[i])
            i += 1
        i += 1  # skip closing fence
        if "cxp-snippet" not in info.split():
            continue
        lang = next((tok for tok in info.split() if tok != "cxp-snippet"), "text")
        counter += 1
        filename = f"{counter:03d}_{re.sub(r'[^A-Za-z0-9]+', '_', rel)}.{lang}"
        snippet_path = out / filename
        snippet_path.write_text("\n".join(body) + "\n", encoding="utf-8")
        rows.append((lang, str(snippet_path), f"{rel}:{fence_start}"))

manifest.write_text(
    "".join("\t".join(row) + "\n" for row in rows), encoding="utf-8"
)
PY

if [ ! -s "${MANIFEST}" ]; then
  echo "FAIL: no cxp-snippet blocks found in README files" >&2
  exit 1
fi

idx=0
while IFS=$'\t' read -r lang snippet location; do
  idx=$((idx + 1))
  run_dir="${TMP_DIR}/run-${idx}"
  mkdir -p "${run_dir}"
  case "${lang}" in
    python)
      if [ -n "${DOC_PYTHONPATH}" ]; then
        ( cd "${run_dir}" && PYTHONPATH="${DOC_PYTHONPATH}" "${PY_BIN}" "${snippet}" ) \
          || { echo "FAIL: snippet ${location}" >&2; exit 1; }
      else
        ( cd "${run_dir}" && "${PY_BIN}" "${snippet}" ) \
          || { echo "FAIL: snippet ${location}" >&2; exit 1; }
      fi
      ;;
    ts|typescript|js|mjs)
      ts_snippet="${run_dir}/snippet.${lang}"
      python3 - "${ROOT}" "${snippet}" "${ts_snippet}" <<'PY'
import pathlib
import re
import sys
from urllib.parse import quote

root = pathlib.Path(sys.argv[1])
source = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
out_path = pathlib.Path(sys.argv[3])

def resolve(match: re.Match) -> str:
    pkg = match.group(1)
    sub = match.group(2)
    base = root / "packages" / pkg / "src"
    target = (base / f"{sub.lstrip('/')}.ts") if sub else (base / "index.ts")
    if not target.exists():
        return match.group(0)
    return f'"file://{quote(str(target))}"'

rewritten = re.sub(
    r'"@cxp-js/([A-Za-z0-9_-]+)(/[A-Za-z0-9_./-]+)?"', resolve, source
)
out_path.write_text(rewritten, encoding="utf-8")
PY
      ( cd "${run_dir}" && "${NODE_BIN}" "${ts_snippet}" ) \
        || { echo "FAIL: snippet ${location}" >&2; exit 1; }
      ;;
    *)
      echo "FAIL: unsupported cxp-snippet language '${lang}' at ${location}" >&2
      exit 1
      ;;
  esac
  echo "  ok   ${location}"
done < "${MANIFEST}"

echo "OK: all cxp-snippet blocks executed"
