"""CLI entry point: python3 -m cxp_gate stdio --mode audit -- <mcp-server-cmd> [args...]"""

from __future__ import annotations

import argparse
import json
import sys

from .canonicalize import parse_json_strict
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
    p_stdio.add_argument("--mode", choices=["audit", "enforce", "lockdown"], default="audit")
    p_stdio.add_argument("--principals", help="Path to CXP principals JSON file")
    p_stdio.add_argument("--report", help="Optional output path for Blast-Radius JSON report")
    p_wrap = sub.add_parser("wrap", help="Transparently sign outbound MCP tools/call frames with CXP mandates")
    p_wrap.add_argument("--store", default="memory", help="memory, redis://..., or postgres://...")
    p_wrap.add_argument("--pq", choices=["compliance", "cnsa20"], default="compliance")
    p_wrap.add_argument("--key", help="env:NAME or path to signing key JSON")
    p_wrap.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=120)

    args = parser.parse_args(flag_args)
    if args.cmd == "wrap":
        if not child_cmd:
            sys.stderr.write("Error: supply wrapped MCP server command after `--`\n")
            sys.exit(1)
        from .cli import run_wrap_stdio

        try:
            code = run_wrap_stdio(
                child_cmd,
                store=args.store,
                pq=args.pq,
                key=args.key,
                ttl_seconds=args.ttl_seconds,
            )
        except Exception as exc:
            sys.stderr.write(f"[cxp-wrap] {exc}\n")
            sys.exit(1)
        sys.exit(code)
    if args.cmd == "stdio":
        if not child_cmd:
            sys.stderr.write("Error: supply wrapped MCP server command after `--`\n")
            sys.exit(1)

        def load_dir() -> dict:
            if not args.principals:
                return {"v": "1.0", "issuer": "local-audit-shadow", "updated_at": "2026-12-09T00:00:00Z", "keys": []}
            with open(args.principals, "r", encoding="utf-8") as fh:
                return parse_json_strict(fh.read())

        gate_kp = generate_key_pair(
            kid="cxp_py_stdio_gate_01", alg="hybrid-ecdsa-p256-mldsa65"
        )
        code = run_stdio_mcp_proxy(
            command=child_cmd,
            get_directory=load_dir,
            gate_private_key=gate_kp["privateKey"],
            mode=args.mode,
            report_path=args.report,
        )
        sys.exit(code)


_VERIFY_HELP = "\n".join(
    [
        "cxp-verify (CXP/1.0 Zero-Dependency CLI Verifier)",
        "",
        "Commands:",
        "  receipt  Verify a CXP-001 Gate Execution Receipt offline against /.well-known/cxp-principals.json",
        "  ledger   Verify CXP-001 Signed Tree Head + Merkle inclusion/consistency proofs",
        "  webhook  Verify legacy CXP inline/detached signed payload against discovery keys",
    ]
)


def _load_json_file(path: str) -> object:
    with open(path, "r", encoding="utf-8") as fh:
        return parse_json_strict(fh.read())


def verify_main(argv: list[str] | None = None) -> None:
    args_list = list(sys.argv[1:] if argv is None else argv)
    command = args_list[0] if args_list else None
    if not command or command in ("--help", "-h"):
        print(_VERIFY_HELP)
        sys.exit(0)

    parser = argparse.ArgumentParser(prog="cxp-verify", add_help=True)
    parser.add_argument("--payload")
    parser.add_argument("--headers")
    parser.add_argument("--receipt")
    parser.add_argument("--sth")
    parser.add_argument("--prev-sth", dest="prev_sth")
    parser.add_argument("--inclusion")
    parser.add_argument("--leaf")
    parser.add_argument("--consistency")
    parser.add_argument("--keys")
    parser.add_argument("--keys-url", dest="keys_url")
    parser.add_argument("--principals")
    parser.add_argument("--principals-url", dest="principals_url")
    parser.add_argument("--issuer")
    parser.add_argument("--mode", choices=["live", "archival"])
    parser.add_argument("--now")
    parser.add_argument("--allow-http-localhost", dest="allow_http_localhost", action="store_true", default=False)
    parsed = parser.parse_args(args_list[1:])

    from .verify import (
        verify_execution_receipt_with_discovery,
        verify_ledger_with_discovery,
        verify_webhook_with_discovery,
    )

    keys_file = parsed.principals or parsed.keys
    discovery_document = _load_json_file(keys_file) if keys_file else None
    discovery_url = parsed.principals_url or parsed.keys_url
    mode_live_default = "archival" if command == "receipt" else "live"
    if command not in ("receipt", "webhook", "ledger"):
        sys.stderr.write(json.dumps({"valid": False, "error": f"Unknown command: {command}"}) + "\n")
        sys.exit(1)

    try:
        if command == "receipt":
            if not parsed.receipt:
                sys.stderr.write(json.dumps({"valid": False, "error": "--receipt <file> is required"}) + "\n")
                sys.exit(1)
            mode = "live" if parsed.mode == "live" else "archival"
            result = verify_execution_receipt_with_discovery(
                _load_json_file(parsed.receipt),
                discovery_document=discovery_document,
                discovery_url=discovery_url,
                expected_issuer=parsed.issuer,
                allow_http_localhost=parsed.allow_http_localhost is True,
                mode=mode,
                now=parsed.now,
            )
        elif command == "webhook":
            if not parsed.payload:
                sys.stderr.write(json.dumps({"valid": False, "error": "--payload <file> is required"}) + "\n")
                sys.exit(1)
            mode = "archival" if parsed.mode == "archival" else "live"
            result = verify_webhook_with_discovery(
                _load_json_file(parsed.payload),
                headers=_load_json_file(parsed.headers) if parsed.headers else None,
                receipt=_load_json_file(parsed.receipt) if parsed.receipt else None,
                discovery_document=discovery_document,
                discovery_url=discovery_url,
                expected_issuer=parsed.issuer,
                allow_http_localhost=parsed.allow_http_localhost is True,
                mode=mode,
                now=parsed.now,
            )
        else:
            if not parsed.sth:
                sys.stderr.write(json.dumps({"valid": False, "error": "--sth <file> is required"}) + "\n")
                sys.exit(1)
            mode = "archival" if parsed.mode == "archival" else "live"
            ledger_kwargs: dict = {}
            if parsed.leaf:
                ledger_kwargs["leaf_entry"] = _load_json_file(parsed.leaf)
            result = verify_ledger_with_discovery(
                _load_json_file(parsed.sth),
                previous_sth=_load_json_file(parsed.prev_sth) if parsed.prev_sth else None,
                inclusion_proof=_load_json_file(parsed.inclusion) if parsed.inclusion else None,
                consistency_proof=_load_json_file(parsed.consistency) if parsed.consistency else None,
                discovery_document=discovery_document,
                discovery_url=discovery_url,
                expected_issuer=parsed.issuer,
                allow_http_localhost=parsed.allow_http_localhost is True,
                mode=mode,
                now=parsed.now,
                **ledger_kwargs,
            )
        print(json.dumps(result, indent=2))
        sys.exit(0 if isinstance(result, dict) and result.get("valid") else 1)
    except SystemExit:
        raise
    except Exception as exc:
        sys.stderr.write(json.dumps({"valid": False, "error": str(exc)}) + "\n")
        sys.exit(1)


if __name__ == "__main__":
    verify_main() if (len(sys.argv) > 1 and sys.argv[1] in ("receipt", "ledger", "webhook", "--help", "-h")) else main()
