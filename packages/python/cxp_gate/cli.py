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

from .crypto import (
    algorithm_strength,
    generate_key_pair,
    has_native_mldsa65,
    is_hybrid_algorithm,
)
from .gate import attach_mandate_to_payload
from .guard import GuardConfigurationError, resolve_stores

_DIAGNOSTIC_LOGGED = False


def _log_pq_diagnostic() -> None:
    global _DIAGNOSTIC_LOGGED
    if _DIAGNOSTIC_LOGGED:
        return
    _DIAGNOSTIC_LOGGED = True
    backend = "native" if has_native_mldsa65() else "WASM (slower)"
    sys.stderr.write(f"[cxp] ML-DSA-65 backend: {backend}\n")
    sys.stderr.flush()


def _required_algorithm(pq: str | None) -> str:
    mode = pq or "compliance"
    if mode == "classical":
        raise GuardConfigurationError(
            'CXP wrap pq "classical" is not permitted: CXP-001 requires hybrid '
            "post-quantum signatures for machine principals"
        )
    if mode == "compliance":
        return "hybrid-ecdsa-p256-mldsa65"
    if mode == "cnsa20":
        return "hybrid-ecdsa-p384-mldsa87"
    raise GuardConfigurationError(
        f"Unknown CXP wrap pq mode: {mode} (expected compliance or cnsa20)"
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
    ttl = 120 if ttl_seconds is None else int(ttl_seconds)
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
            out = line
            try:
                signed = sign_line(line)
                if signed is not None:
                    out = signed + "\n"
            except Exception as exc:
                sys.stderr.write(f"[cxp-wrap] failed to sign frame: {exc}\n")
                sys.stderr.flush()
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
    if not raw or raw[0] in ("-h", "--help", "help"):
        print(
            "cxp-proxy-py — zero-config CXP stdio wrapper for MCP servers\n\n"
            "Usage:\n"
            "  python -m cxp_gate.cli wrap [--store memory|redis://|postgres://]\n"
            "      [--pq compliance|cnsa20] [--key env:NAME|path] -- server --flag\n"
        )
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

    parser = argparse.ArgumentParser(prog="cxp-proxy-py wrap")
    parser.add_argument("--store", default="memory")
    parser.add_argument("--pq", default="compliance")
    parser.add_argument("--key")
    parser.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=120)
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
