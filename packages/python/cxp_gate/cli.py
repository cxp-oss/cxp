"""Transparent stdio CXP wrapper for outbound MCP tool calls.

``python -m cxp_gate.cli wrap`` (and ``python -m cxp_gate wrap``) spawns an
unmodified MCP stdio server, signs outbound JSON-RPC ``tools/call`` frames by
attaching ``params._meta.cxp_mandate``, and forwards lifecycle frames untouched.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from typing import Any

from .canonicalize import parse_json_strict
from .crypto import (
    algorithm_strength,
    generate_key_pair,
    get_mldsa65_backend,
    is_hybrid_algorithm,
)
from .diagnostics import denial_hint
from .gate import attach_mandate_to_payload
from .guard import GuardConfigurationError, resolve_stores

_DIAGNOSTIC_LOGGED = False


def _log_pq_diagnostic() -> None:
    global _DIAGNOSTIC_LOGGED
    if _DIAGNOSTIC_LOGGED:
        return
    _DIAGNOSTIC_LOGGED = True
    if os.environ.get("CXP_DEBUG") != "1":
        return
    backend = get_mldsa65_backend()
    sys.stderr.write(f"[cxp] ML-DSA-65 backend: {backend}\n")
    sys.stderr.flush()


def _required_algorithm(pq: str | None) -> str:
    mode = pq or "compliance"
    if mode == "classical":
        raise GuardConfigurationError(
            'CXP wrap pq "classical" is not permitted: CXP-001 requires hybrid '
            "post-quantum signatures for machine principals "
            "(legal values: compliance, cnsa20)"
        )
    if mode == "compliance":
        return "hybrid-ecdsa-p256-mldsa65"
    if mode == "cnsa20":
        return "hybrid-ecdsa-p384-mldsa87"
    raise GuardConfigurationError(
        f"Unknown CXP wrap pq mode: {mode} (legal values: compliance, cnsa20)"
    )


def _is_private_key_object(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if not isinstance(value.get("kid"), str) or not isinstance(value.get("alg"), str):
        return False
    return any(
        isinstance(value.get(field), str)
        for field in ("ecdsaP256", "ecdsaP384", "ed25519", "mlDsa65Seed", "mlDsa87Seed", "mlDsa65")
    )


def _read_key_source(ref: str) -> str:
    if ref.startswith("env:"):
        name = ref[4:]
        if not name:
            raise GuardConfigurationError("CXP wrap --key env: requires a variable name")
        value = os.environ.get(name)
        if value is None or value.strip() == "":
            raise GuardConfigurationError(
                f"CXP wrap --key environment variable {name} is not set"
            )
        return value
    path = ref[5:] if ref.startswith("file:") else ref
    if not path:
        raise GuardConfigurationError("CXP wrap --key requires a file path or env:NAME")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise GuardConfigurationError(f"CXP wrap key file not readable: {path}: {exc}") from exc


def _parse_key_material(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        parsed = json.loads(text)
    except Exception as exc:
        raise GuardConfigurationError(f"CXP wrap key material is not valid JSON: {exc}") from exc
    if _is_private_key_object(parsed):
        return parsed, []
    if not isinstance(parsed, dict):
        raise GuardConfigurationError("CXP wrap key material must be a private key JSON object")
    candidates = [
        parsed.get("privateKey"),
        parsed.get("private_key"),
        parsed.get("agentPrivateKey"),
        parsed.get("agent_private_key"),
    ]
    agent = parsed.get("agent")
    if isinstance(agent, dict):
        candidates.extend([agent.get("privateKey"), agent.get("private_key")])
    private_key = next((c for c in candidates if _is_private_key_object(c)), None)
    if private_key is None:
        raise GuardConfigurationError(
            "CXP wrap key material does not contain a private key "
            "(expected privateKey, agentPrivateKey, or a key object)"
        )
    raw_chain = parsed.get("delegationChain", parsed.get("delegation_chain"))
    if raw_chain is None:
        chain: list[dict[str, Any]] = []
    else:
        chain = list(raw_chain) if isinstance(raw_chain, list) else [raw_chain]
        for grant in chain:
            if not isinstance(grant, dict) or not isinstance(grant.get("body"), dict):
                raise GuardConfigurationError(
                    "CXP wrap delegation chain contains an invalid grant"
                )
    return private_key, chain


def _validate_key_algorithm(private_key: dict[str, Any], required: str) -> None:
    alg = private_key.get("alg")
    if not isinstance(alg, str) or not is_hybrid_algorithm(alg):
        raise GuardConfigurationError(
            f"CXP wrap signing key algorithm {alg} is not permitted: hybrid "
            f"post-quantum signatures are required ({required})"
        )
    if algorithm_strength(alg) < algorithm_strength(required):
        raise GuardConfigurationError(
            f"CXP wrap signing key algorithm {alg} is weaker than required profile {required}"
        )


def create_frame_signer(
    *,
    pq: str | None = None,
    key: str | None = None,
    ttl_seconds: int | None = None,
):
    """Returns ``sign_line(line) -> str | None`` for outbound MCP frames."""
    required = _required_algorithm(pq)
    _log_pq_diagnostic()
    if key is not None:
        private_key, delegation_chain = _parse_key_material(_read_key_source(key))
        _validate_key_algorithm(private_key, required)
    else:
        kp = generate_key_pair(kid="cxp_wrap_agent", alg=required)
        private_key = kp["privateKey"]
        delegation_chain = []
    ttl = 60 if ttl_seconds is None else int(ttl_seconds)
    if ttl <= 0:
        raise GuardConfigurationError("CXP wrap --ttl-seconds must be a positive integer")

    def _sign_line(line: str) -> str | None:
        text = line.strip()
        if not text:
            return None
        try:
            frame = json.loads(text)
        except Exception:
            return None
        if not isinstance(frame, dict):
            return None
        if frame.get("jsonrpc") != "2.0" or frame.get("method") != "tools/call":
            return None
        params = frame.get("params")
        if not isinstance(params, dict):
            return None
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return None
        meta = params.get("_meta")
        if isinstance(meta, dict) and "cxp_mandate" in meta:
            return None
        signed = attach_mandate_to_payload(
            private_key,
            frame,
            {
                "delegationChain": delegation_chain,
                "ttlSeconds": ttl,
            },
        )
        return json.dumps(signed["signedBody"], separators=(",", ":"))

    class _FrameSigner:
        def sign_line(self, line: str) -> str | None:
            return _sign_line(line)

        def __call__(self, line: str) -> str | None:
            return _sign_line(line)

    return _FrameSigner()


def _parse_json_strict_text(text: str, label: str) -> Any:
    try:
        return parse_json_strict(text)
    except Exception as exc:
        raise GuardConfigurationError(f"Invalid {label} JSON: {exc}") from exc


def run_init_command(
    *,
    pq: str | None = None,
    kid: str | None = None,
    out: str | None = None,
) -> None:
    """Generates a hybrid key pair and writes ``{privateKey, publicKey, delegationChain}``."""
    algorithm = _required_algorithm(pq)
    resolved_kid = kid or "cxp_agent"
    pair = generate_key_pair(kid=resolved_kid, alg=algorithm)
    bundle = {
        "privateKey": pair["privateKey"],
        "publicKey": pair["publicKey"],
        "delegationChain": [],
    }
    json_text = json.dumps(bundle, indent=2)
    if out is not None:
        target = os.path.abspath(out)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json_text + "\n")
        finally:
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        summary = {
            "kid": pair["publicKey"]["kid"],
            "alg": pair["publicKey"]["alg"],
            "out": target,
        }
        sys.stdout.write(json.dumps(summary) + "\n")
        return
    sys.stdout.write(json_text + "\n")


def run_sign_command(
    *,
    key: str | None = None,
    pq: str | None = None,
    ttl_seconds: int | None = None,
    tool: str | None = None,
    args: str | None = None,
    payload: str | None = None,
) -> None:
    """Signs an MCP ``tools/call`` payload (or a supplied payload file) with a CXP mandate."""
    algorithm = _required_algorithm(pq)
    if ttl_seconds is not None and ttl_seconds <= 0:
        raise GuardConfigurationError("Invalid --ttl-seconds (expected a positive integer)")
    resolved_ttl = 60 if ttl_seconds is None else int(ttl_seconds)
    delegation_chain: list[dict[str, Any]] = []
    if key is not None:
        private_key, delegation_chain = _parse_key_material(_read_key_source(key))
        _validate_key_algorithm(private_key, algorithm)
    else:
        pair = generate_key_pair(kid="cxp_sign_agent", alg=algorithm)
        private_key = pair["privateKey"]

    if payload is not None:
        if not os.path.exists(payload):
            raise GuardConfigurationError(f"Payload file not found: {payload}")
        with open(payload, "r", encoding="utf-8") as fh:
            body = _parse_json_strict_text(fh.read(), "payload")
    else:
        if not tool:
            raise GuardConfigurationError("Provide --payload <file> or --tool <name>")
        parsed_args = (
            {} if args is None else _parse_json_strict_text(args, "--args")
        )
        if not isinstance(parsed_args, dict):
            raise GuardConfigurationError("--args JSON must be an object")
        body = {
            "jsonrpc": "2.0",
            "id": "cxp_sign_1",
            "method": "tools/call",
            "params": {"name": tool, "arguments": parsed_args},
        }

    options: dict[str, Any] = {
        "delegationChain": delegation_chain,
        "ttlSeconds": resolved_ttl,
    }
    signed = attach_mandate_to_payload(private_key, body, options)
    sys.stdout.write(json.dumps(signed["signedBody"], separators=(",", ":")) + "\n")


def _classify_principal(alg: str) -> str:
    if is_hybrid_algorithm(alg):
        return "witness" if "p384" in alg else "machine"
    return "human" if alg == "ecdsa-p256" else "unknown"


def run_inspect_command(
    *,
    key: str | None = None,
    receipt: str | None = None,
) -> None:
    """Prints a summary of a key file or an execution receipt."""
    if key is not None:
        private_key, delegation_chain = _parse_key_material(_read_key_source(key))
        alg = str(private_key.get("alg") or "")
        summary = {
            "kind": "key",
            "kid": private_key.get("kid"),
            "alg": private_key.get("alg"),
            "hybrid": is_hybrid_algorithm(alg),
            "principalClass": _classify_principal(alg),
            "hasDelegationChain": len(delegation_chain) > 0,
        }
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        return
    if receipt is not None:
        if not os.path.exists(receipt):
            raise GuardConfigurationError(
                f"Inspect could not read receipt file: {receipt} (check the path)"
            )
        with open(receipt, "r", encoding="utf-8") as fh:
            doc = _parse_json_strict_text(fh.read(), "receipt")
        body = doc.get("body") if isinstance(doc, dict) else None
        if not isinstance(body, dict):
            raise GuardConfigurationError(
                'Inspect expected a CXP execution receipt JSON object with a '
                '"body" field; this file has a different shape'
            )
        summary = {
            "kind": "receipt",
            "receipt_id": body.get("receipt_id"),
            "decision": body.get("decision"),
            "reason": body.get("reason"),
            "tool": body.get("tool"),
            "env": body.get("env"),
            "executor_kid": body.get("executor_kid"),
            "executor_type": body.get("executor_type"),
            "approver_kids": body.get("approver_kids"),
            "mutation_sha256": body.get("mutation_sha256"),
            "mandate_sha256": body.get("mandate_sha256"),
            "gate_kid": body.get("gate_kid"),
            "ts": body.get("ts"),
        }
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        if summary["decision"] == "DENY":
            hint = denial_hint(summary["reason"] if isinstance(summary["reason"], str) else None)
            if hint:
                sys.stderr.write(
                    f"denied: {summary['reason']}\n  → {hint}\n"
                )
        return
    raise GuardConfigurationError(
        "Provide --key <file|env:NAME> or --receipt <file>"
    )


def resolve_wrap_store(store: str | None) -> None:
    """Fail-closed store liveness probe at wrap startup."""
    dsn = store or "memory"
    if dsn == "memory":
        return
    if not isinstance(dsn, str):
        raise GuardConfigurationError("CXP wrap store DSN must be a string")
    stores = resolve_stores(dsn)
    try:
        loop = stores.get("loop")
        close_fn = stores.get("close")
        if loop is not None and close_fn is not None:
            try:
                loop.run(close_fn())
            except Exception:
                pass
    finally:
        loop = stores.get("loop")
        if loop is not None:
            loop.close()


def run_wrap_stdio(
    command: list[str],
    *,
    store: str | None = None,
    pq: str | None = None,
    key: str | None = None,
    ttl_seconds: int | None = None,
) -> int:
    if not command:
        raise GuardConfigurationError("Provide the wrapped MCP server command after `--`")
    resolve_wrap_store(store)
    sign_line = create_frame_signer(pq=pq, key=key, ttl_seconds=ttl_seconds)
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_stdout() -> None:
        assert proc.stdout is not None
        for out_line in proc.stdout:
            sys.stdout.write(out_line)
            sys.stdout.flush()

    pump = threading.Thread(target=_pump_stdout, daemon=True)
    pump.start()
    try:
        for line in sys.stdin:
            try:
                signed = sign_line(line)
            except Exception as exc:
                sys.stderr.write(f"[cxp-wrap] failed to sign frame: {exc}\n")
                sys.stderr.flush()
                continue
            out = signed + "\n" if signed is not None else line
            proc.stdin.write(out)
            proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        code = proc.wait()
        pump.join(timeout=2.0)
    return code


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] in ("--version", "-V", "version"):
        from . import __version__

        sys.stdout.write(f"{__version__}\n")
        return 0
    if not raw or raw[0] in ("-h", "--help", "help"):
        from . import __version__

        print(
            "cxp wrap — sign outbound MCP tools/call frames with CXP mandates\n"
            f"Version: {__version__}\n\n"
            "Usage:\n"
            "  cxp demo [--fast] [--json] [--no-color] [--pq compliance|cnsa20]\n"
            "  cxp wrap [--store memory|redis://|postgres://]\n"
            "      [--pq compliance|cnsa20] [--key env:NAME|path] [--ttl-seconds N] -- server --flag\n\n"
            "Other commands (init, sign, verify, inspect) are available via `cxp`\n"
            "or `python -m cxp_gate`.\n"
        )
        return 0
    if raw[0] == "demo":
        import argparse

        parser = argparse.ArgumentParser(prog="cxp demo")
        parser.add_argument("--fast", action="store_true")
        parser.add_argument("--json", dest="json_output", action="store_true")
        parser.add_argument("--no-color", dest="no_color", action="store_true")
        parser.add_argument(
            "--pq",
            choices=["compliance", "cnsa20"],
            default="compliance",
        )
        parsed = parser.parse_args(raw[1:])
        from .demo import run_demo

        try:
            run_demo(
                fast=parsed.fast,
                json_output=parsed.json_output,
                no_color=parsed.no_color,
                pq=parsed.pq,
            )
        except Exception as exc:
            sys.stderr.write(f"[cxp-wrap] {exc}\n")
            return 1
        return 0
    if raw[0] != "wrap":
        sys.stderr.write(f"[cxp-wrap] unknown command: {raw[0]}\n")
        return 1
    rest = raw[1:]
    if "--" in rest:
        idx = rest.index("--")
        flags = rest[:idx]
        child = rest[idx + 1 :]
    else:
        flags = rest
        child = []
    import argparse

    parser = argparse.ArgumentParser(prog="cxp wrap")
    parser.add_argument("--store", default="memory")
    parser.add_argument("--pq", default="compliance")
    parser.add_argument("--key")
    parser.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=60)
    parsed = parser.parse_args(flags)
    if not child:
        sys.stderr.write("Error: supply wrapped MCP server command after `--`\n")
        return 1
    try:
        return run_wrap_stdio(
            child,
            store=parsed.store,
            pq=parsed.pq,
            key=parsed.key,
            ttl_seconds=parsed.ttl_seconds,
        )
    except Exception as exc:
        sys.stderr.write(f"[cxp-wrap] {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
