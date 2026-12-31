#!/usr/bin/env bash
# Build publishable artifacts locally, without publishing anything.
#
#   dist/npm/   -> @cxp-js/* tarballs (compiled ESM + .d.ts)
#   dist/pypi/  -> cxp-py wheel + sdist
#
# Nothing here touches a registry.
#
# Usage: ./scripts/pack.sh [all|npm|python]
# `python` skips the npm build entirely, so it needs no Node.js toolchain.
#
# The npm tarballs are built by scripts/build-dist.mjs: JavaScript comes from
# Node's own type stripper (the transform Node applies when running the `.ts`
# sources, so shipped bytes behave exactly like tested bytes), and `.d.ts` comes
# from `tsc --emitDeclarationOnly --noCheck`. `typescript` and `@types/node` are
# devDependencies; the published manifests carry no third-party dependencies.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="${NODE_BIN:-node}"
[ -x "${NODE_BIN}" ] || NODE_BIN="$(command -v node)"

TARGET="${1:-all}"
case "${TARGET}" in
  all|npm|python) ;;
  *) echo "usage: $(basename "$0") [all|npm|python]" >&2; exit 2 ;;
esac

NPM_OUT="${ROOT}/dist/npm"
PYPI_OUT="${ROOT}/dist/pypi"

mkdir -p "${NPM_OUT}" "${PYPI_OUT}"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }

if [ "${TARGET}" != "python" ]; then
  log "Compiling package output (dist/)"
  "${NODE_BIN}" --no-warnings "${ROOT}/scripts/build-dist.mjs"

  log "Packing npm tarballs into dist/npm"
  rm -f "${NPM_OUT}"/*.tgz
  for pkg in canonicalize sign merkle gate gate-store verify adapters cli; do
    ( cd "${ROOT}/packages/${pkg}" && npm pack --pack-destination "${NPM_OUT}" --silent >/dev/null )
    printf '  %s\n' "@cxp-js/${pkg}"
  done
fi

if [ "${TARGET}" != "npm" ]; then
  log "Building cxp-py artifacts into dist/pypi"
  rm -f "${PYPI_OUT}"/cxp-py-*.tar.gz "${PYPI_OUT}"/cxp_py-*.whl
  # --no-build-isolation keeps the build hermetic (no PyPI fetch at pack time),
  # so the backend has to be present already.
  python3 -c 'import setuptools, wheel' 2>/dev/null \
    || { echo "pack.sh: install the build backend first: python3 -m pip install setuptools wheel" >&2; exit 1; }
  python3 -m pip wheel "${ROOT}/packages/python" --no-deps --no-build-isolation -w "${PYPI_OUT}" >/dev/null
  python3 - <<'PY' "${ROOT}/packages/python" "${PYPI_OUT}"
import os, sys
import setuptools.build_meta as backend
project, out = sys.argv[1], sys.argv[2]
os.chdir(project)
name = backend.build_sdist(os.path.abspath(out))
print("  " + name)
PY
fi

log "Artifacts:"
ls -1 "${NPM_OUT}" "${PYPI_OUT}"
