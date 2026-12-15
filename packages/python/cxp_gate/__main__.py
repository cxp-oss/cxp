"""CLI entry point: python3 -m cxp_gate stdio --mode audit -- <mcp-server-cmd> [args...]"""

from __future__ import annotations

import argparse
import json
import sys

from .crypto import generate_key_pair
from .gate import run_stdio_mcp_proxy


def main() -> None:
    raw = sys.argv[1:]
    if "--" in raw:
        idx = raw.index("--")
        flag_args = raw[:idx]
        child_cmd = raw[idx + 1 :]
    else:
        flag_args = raw
        child_cmd = []

    parser = argparse.ArgumentParser(prog="cxp-gate-py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_stdio = sub.add_parser("stdio", help="Wrap a local MCP stdio server in shadow audit or enforce mode")
    p_stdio.add_argument("--mode", choices=["audit", "enforce"], default="audit")
    p_stdio.add_argument("--principals", help="Path to CXP principals JSON file")
    p_stdio.add_argument("--report", help="Optional output path for Blast-Radius JSON report")

    args = parser.parse_args(flag_args)
    if args.cmd == "stdio":
        if not child_cmd:
            sys.stderr.write("Error: supply wrapped MCP server command after `--`\n")
            sys.exit(1)

        def load_dir() -> dict:
            if not args.principals:
                return {"v": "1.0", "issuer": "local-audit-shadow", "updated_at": "2026-12-09T00:00:00Z", "keys": []}
            with open(args.principals, "r", encoding="utf-8") as fh:
                return json.load(fh)

        gate_kp = generate_key_pair(kid="cxp_py_stdio_gate_01")
        code = run_stdio_mcp_proxy(
            command=child_cmd,
            get_directory=load_dir,
            gate_private_key=gate_kp["privateKey"],
            mode=args.mode,
            report_path=args.report,
        )
        sys.exit(code)


if __name__ == "__main__":
    main()
