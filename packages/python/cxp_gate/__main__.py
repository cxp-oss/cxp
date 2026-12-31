"""CLI entry point: python3 -m cxp_gate stdio --mode audit -- <mcp-server-cmd> [args...]"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .canonicalize import parse_json_strict
from .crypto import generate_key_pair
from .diagnostics import denial_hint, reason_from_error
from .gate import run_stdio_mcp_proxy


def main() -> None:
    raw = sys.argv[1:]
    if raw and raw[0] in ("--version", "-V", "version"):
        sys.stdout.write(f"{__version__}\n")
        return
    if raw and raw[0] == "verify":
        verify_main(raw[1:])
        return
    if "--" in raw:
        idx = raw.index("--")
        flag_args = raw[:idx]
        child_cmd = raw[idx + 1 :]
    else:
        flag_args = raw
        child_cmd = []

    parser = argparse.ArgumentParser(
        prog="cxp",
        description=(
            "cxp — zero-config CXP stdio wrapper and key/receipt tooling\n"
            f"Version: {__version__}"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", "-V", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_stdio = sub.add_parser("stdio", help="Wrap a local MCP stdio server in shadow audit or enforce mode")
    p_stdio.add_argument("--mode", choices=["audit", "enforce", "lockdown"], default="audit")
    p_stdio.add_argument("--principals", help="Path to CXP principals JSON file")
    p_stdio.add_argument("--report", help="Optional output path for Blast-Radius JSON report")
    p_demo = sub.add_parser(
        "demo", help="Run the interactive three-act allow/deny/verify demo"
    )
    p_demo.add_argument("--fast", action="store_true", help="Skip pacing delays")
    p_demo.add_argument("--json", dest="json_output", action="store_true", help="Emit NDJSON")
    p_demo.add_argument("--no-color", dest="no_color", action="store_true", help="Disable ANSI colors")
    p_demo.add_argument(
        "--pq",
        choices=["compliance", "cnsa20"],
        default="compliance",
        help="Signature profile (legal values: compliance or cnsa20)",
    )
    p_wrap = sub.add_parser("wrap", help="Transparently sign outbound MCP tools/call frames with CXP mandates")
    p_wrap.add_argument("--store", default="memory", help="memory, redis://..., or postgres://...")
    p_wrap.add_argument(
        "--pq",
        choices=["compliance", "cnsa20"],
        default="compliance",
        help="Signature profile (legal values: compliance or cnsa20)",
    )
    p_wrap.add_argument("--key", help="env:NAME or path to signing key JSON")
    p_wrap.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=60)
    p_init = sub.add_parser("init", help="Generate a hybrid key pair and delegation skeleton")
    p_init.add_argument(
        "--pq",
        choices=["compliance", "cnsa20"],
        default="compliance",
        help="Signature profile (legal values: compliance or cnsa20)",
    )
    p_init.add_argument("--kid")
    p_init.add_argument("--out")
    p_sign = sub.add_parser("sign", help="Sign an MCP tools/call payload with a CXP mandate")
    p_sign.add_argument("--key")
    p_sign.add_argument(
        "--pq",
        choices=["compliance", "cnsa20"],
        default="compliance",
        help="Signature profile (legal values: compliance or cnsa20)",
    )
    p_sign.add_argument("--tool")
    p_sign.add_argument("--args")
    p_sign.add_argument("--payload")
    p_sign.add_argument("--ttl-seconds", dest="ttl_seconds", type=int)
    p_inspect = sub.add_parser("inspect", help="Summarize a key file or execution receipt")
    p_inspect.add_argument("--key")
    p_inspect.add_argument("--receipt")
    sub.add_parser(
        "verify",
        help="Verify a receipt, Merkle ledger, or webhook (receipt|ledger|webhook)",
    )

    args = parser.parse_args(flag_args)
    if args.cmd in ("init", "sign", "inspect", "demo"):
        from .cli import run_init_command, run_inspect_command, run_sign_command

        try:
            if args.cmd == "demo":
                from .demo import run_demo

                run_demo(
                    fast=args.fast,
                    json_output=args.json_output,
                    no_color=args.no_color,
                    pq=args.pq,
                )
            elif args.cmd == "init":
                run_init_command(pq=args.pq, kid=args.kid, out=args.out)
            elif args.cmd == "sign":
                run_sign_command(
                    key=args.key,
                    pq=args.pq,
                    ttl_seconds=args.ttl_seconds,
                    tool=args.tool,
                    args=args.args,
                    payload=args.payload,
                )
            else:
                run_inspect_command(key=args.key, receipt=args.receipt)
        except Exception as exc:
            sys.stderr.write(f"[cxp-wrap] {exc}\n")
            reason = reason_from_error(str(exc))
            hint = denial_hint(reason)
            if reason and hint:
                sys.stderr.write(f"denied: {reason}\n  → {hint}\n")
            sys.exit(1)
        return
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
    if command in ("--version", "-V"):
        sys.stdout.write(f"{__version__}\n")
        sys.exit(0)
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
        if isinstance(result, dict) and not result.get("valid"):
            reason = result.get("reason") or result.get("error")
            hint = denial_hint(reason if isinstance(reason, str) else None)
            if isinstance(reason, str) and hint:
                sys.stderr.write(f"denied: {reason}\n  → {hint}\n")
        sys.exit(0 if isinstance(result, dict) and result.get("valid") else 1)
    except SystemExit:
        raise
    except Exception as exc:
        sys.stderr.write(json.dumps({"valid": False, "error": str(exc)}) + "\n")
        sys.exit(1)


if __name__ == "__main__":
    verify_main() if (len(sys.argv) > 1 and sys.argv[1] in ("receipt", "ledger", "webhook")) else main()
