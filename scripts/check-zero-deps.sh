#!/usr/bin/env bash
# Enforce the zero third-party runtime dependency invariant for every published
# package and the docs platform.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 - "${ROOT}" <<'PY'
import json
import pathlib
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
failed = False


def fail(message):
    global failed
    failed = True
    print(f"FAIL: {message}", file=sys.stderr)


package_files = sorted((root / "packages").glob("*/package.json"))
if not package_files:
    fail("no packages/*/package.json manifests found")

for manifest in package_files:
    pkg = json.loads(manifest.read_text(encoding="utf-8"))
    rel = manifest.relative_to(root)
    version = pkg.get("version")
    deps = pkg.get("dependencies", {})
    if not isinstance(deps, dict):
        fail(f"{rel}: dependencies must be an object")
        continue
    if pkg.get("name", "").startswith("@cxp-js/"):
        for name, spec in deps.items():
            if not name.startswith("@cxp-js/"):
                fail(f"{rel}: forbidden third-party runtime dependency {name}@{spec}")
            elif spec != version:
                fail(
                    f"{rel}: sibling dependency {name}@{spec} must be pinned to "
                    f"same version {version}"
                )
        print(f"PASS: {rel} runtime dependencies are empty or same-version @cxp-js siblings")
    else:
        if deps != {}:
            fail(f"{rel}: runtime dependencies must be {{}}, got {deps}")
        else:
            print(f"PASS: {rel} has zero third-party runtime dependencies")

platform = root / "apps" / "platform" / "package.json"
if platform.exists():
    pkg = json.loads(platform.read_text(encoding="utf-8"))
    if pkg.get("dependencies", {}) != {}:
        fail(f"apps/platform/package.json: runtime dependencies must be {{}}")
    else:
        print("PASS: apps/platform/package.json has zero third-party runtime dependencies")

pyproject = root / "packages" / "python" / "pyproject.toml"
if not pyproject.exists():
    fail("missing packages/python/pyproject.toml")
else:
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = data.get("project", {}).get("dependencies")
    if deps != ["cryptography>=51.0.1"]:
        fail(
            "packages/python/pyproject.toml: runtime dependencies must be "
            f'["cryptography>=51.0.1"], got {deps}'
        )
    else:
        print("PASS: packages/python/pyproject.toml depends only on cryptography>=51.0.1")

if failed:
    sys.exit(1)
print("Zero runtime dependency invariant holds.")
PY
