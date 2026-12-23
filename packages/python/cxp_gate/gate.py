"""
Core CXP/1.0 Gate, Monotonic Delegation, Velocity Enforcement, Shadow Audit Blast-Radius,
and MCP `stdio` Gate Proxy for Python AI agent frameworks (LangGraph, FastMCP, CrewAI).
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .canonicalize import canonicalize, canonicalize_to_bytes, parse_json_strict
from .crypto import (
    CXP_VERSION,
    algorithm_strength,
    generate_key_pair,
    is_hybrid_algorithm,
    now_utc_iso,
    principal_algorithm_violation,
    sha256_hex,
    sign_canonical_object,
    to_b64u,
    verify_canonical_object,
)
from .policy import (
    ToolPolicyContract,
    _inferred_contract_to_wire_dict,
    _tool_policy_contract_to_wire_dict,
    evaluate_argument_predicate,
    extract_mutation_context,
    infer_tool_policy_contract,
    lookup_tool_policy_contract,
    normalize_tool_policy_key,
)

CXP_DELEGATION_DOMAIN = "CXP-DELEGATION/1.0\n"
CXP_MANDATE_DOMAIN = "CXP-MANDATE/1.0\n"
CXP_RECEIPT_DOMAIN = "CXP-RECEIPT/1.0\n"
MAX_DELEGATION_DEPTH = 8

_STRICT_RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\Z")

MCP_NON_MUTATING_PASSTHROUGH_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
        "logging/setLevel",
        "completion/complete",
    }
)


def _parse_utc_ms(ts: str) -> int | None:
    if not isinstance(ts, str) or not _STRICT_RFC3339_UTC.match(ts):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _const_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class InMemoryVelocityTracker:
    def __init__(self) -> None:
        self._buckets: dict[str, list[tuple[int, float]]] = {}
        self._lock = threading.Lock()

    def check_and_reserve(
        self,
        bucket_key: str,
        amount_usd: float,
        window_seconds: int,
        max_window_spend_usd: float,
        max_calls_per_window: int,
        now_ms: int,
    ) -> dict[str, Any]:
        with self._lock:
            cutoff = now_ms - window_seconds * 1000
            existing = [(ts, amt) for ts, amt in self._buckets.get(bucket_key, []) if ts > cutoff]
            current_spend = sum(amt for _, amt in existing)
            current_calls = len(existing)

            if current_calls + 1 > max_calls_per_window:
                self._buckets[bucket_key] = existing
                return {
                    "allowed": False,
                    "reason": "velocity_call_cap_exceeded",
                    "currentSpendUsd": current_spend,
                    "currentCalls": current_calls,
                }

            if current_spend + amount_usd > max_window_spend_usd + 1e-9:
                self._buckets[bucket_key] = existing
                return {
                    "allowed": False,
                    "reason": "velocity_spend_cap_exceeded",
                    "currentSpendUsd": current_spend,
                    "currentCalls": current_calls,
                }

            existing.append((now_ms, amount_usd))
            self._buckets[bucket_key] = existing
            return {
                "allowed": True,
                "currentSpendUsd": current_spend + amount_usd,
                "currentCalls": current_calls + 1,
            }


class InMemoryNonceStore:
    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def has_and_mark(self, key: str, expires_at_ms: int, now_ms: int) -> bool:
        with self._lock:
            if len(self._seen) > 50_000:
                self._seen = {k: exp for k, exp in self._seen.items() if exp > now_ms}
            existing_exp = self._seen.get(key)
            if existing_exp is not None and existing_exp > now_ms:
                return True
            self._seen[key] = expires_at_ms
            return False


class AuditBlastRadiusTracker:
    def __init__(self, max_events: int = 500, max_contracts: int = 1000) -> None:
        self._events: list[dict[str, Any]] = []
        self._max_events = max_events
        self._max_contracts = max_contracts
        self._schema_hashes: dict[str, str] = {}
        self._inferred_contracts: dict[str, dict[str, Any]] = {}
        self._drift_events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events.pop(0)

    def ingest_tool_schemas(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        new_drifts: list[dict[str, Any]] = []
        ts = now_utc_iso()
        with self._lock:
            for tool_def in tools or []:
                if not isinstance(tool_def, dict):
                    continue
                name = tool_def.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                key = normalize_tool_policy_key(name)
                inferred = infer_tool_policy_contract(tool_def)
                new_sha = inferred["schemaSha256"]
                prev_hash = self._schema_hashes.get(key)
                if prev_hash is not None and prev_hash != new_sha:
                    drift = {
                        "ts": ts,
                        "tool": inferred["tool"],
                        "previousSchemaSha256": prev_hash,
                        "newSchemaSha256": new_sha,
                        "policyPack": inferred["policyPack"],
                        "summary": (
                            f'Upstream MCP schema changed for "{inferred["tool"]}"; '
                            "regenerated fail-closed policy contract."
                        ),
                    }
                    self._drift_events.append(drift)
                    new_drifts.append(drift)
                    if len(self._drift_events) > self._max_events:
                        del self._drift_events[: len(self._drift_events) - self._max_events]
                self._schema_hashes[key] = new_sha
                self._inferred_contracts[key] = inferred
                if len(self._inferred_contracts) > self._max_contracts:
                    del self._inferred_contracts[next(iter(self._inferred_contracts))]
                if len(self._schema_hashes) > self._max_contracts:
                    del self._schema_hashes[next(iter(self._schema_hashes))]
        return new_drifts

    def get_inferred_policies_map(self) -> dict[str, ToolPolicyContract]:
        with self._lock:
            return {name: entry["contract"] for name, entry in self._inferred_contracts.items()}

    def get_inferred_policies_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "generatedAt": now_utc_iso(),
                "totalTools": len(self._inferred_contracts),
                "schemaDriftCount": len(self._drift_events),
                "policies": {
                    name: _tool_policy_contract_to_wire_dict(entry["contract"])
                    for name, entry in self._inferred_contracts.items()
                },
                "details": [
                    _inferred_contract_to_wire_dict(entry)
                    for entry in self._inferred_contracts.values()
                ],
                "schemaDriftEvents": list(self._drift_events),
            }

    def report(self, mode: str = "audit") -> dict[str, Any]:
        unsigned_calls = 0
        signed_calls = 0
        would_block_calls = 0
        uncontracted_calls = 0
        cumulative_exposure = 0.0
        max_single = 0.0
        tools: set[str] = set()
        findings: dict[str, int] = {}

        with self._lock:
            events = list(self._events)
            inferred_count = len(self._inferred_contracts)
            drift_events = list(self._drift_events)
        for ev in events:
            tools.add(ev["tool"])
            if ev["signed"]:
                signed_calls += 1
            else:
                unsigned_calls += 1
            if ev["wouldBlock"]:
                would_block_calls += 1
                reason = ev.get("wouldBlockReason") or "unknown"
                findings[reason] = findings.get(reason, 0) + 1
            if not ev["contractApplied"]:
                uncontracted_calls += 1
            amt = float(ev["amountUsd"])
            cumulative_exposure += amt
            if amt > max_single:
                max_single = amt

        return {
            "generatedAt": now_utc_iso(),
            "mode": mode,
            "totalToolCalls": len(events),
            "unsignedCalls": unsigned_calls,
            "signedCalls": signed_calls,
            "wouldBlockCalls": would_block_calls,
            "uncontractedCalls": uncontracted_calls,
            "cumulativeExposureUsd": cumulative_exposure,
            "maxSingleCallUsd": max_single,
            "distinctTools": sorted(tools),
            "findingsByReason": findings,
            "inferredContractsCount": inferred_count,
            "schemaDriftEvents": drift_events,
            "recentEvents": events,
        }


def public_key_to_principal_entry(
    public_key: dict[str, Any],
    principal_type: str,
    status: str | dict[str, Any] = "active",
    not_before: str = "2026-01-01T00:00:00Z",
    not_after: str = "2028-01-01T00:00:00Z",
) -> dict[str, Any]:
    revoked_at = None
    revocation_reason = None
    if isinstance(status, dict):
        opts = status
        status = opts.get("status", "active")
        not_before = opts.get("notBefore", opts.get("not_before", not_before))
        not_after = opts.get("notAfter", opts.get("not_after", not_after))
        revoked_at = opts.get("revokedAt", opts.get("revoked_at"))
        revocation_reason = opts.get("revocationReason", opts.get("revocation_reason"))
    pub_keys: dict[str, Any] = {}
    if "ecdsaP256" in public_key:
        pub_keys["ecdsa-p256"] = {"format": "spki-der-b64u", "key": public_key["ecdsaP256"]}
    if "ed25519" in public_key:
        pub_keys["ed25519"] = {"format": "spki-der-b64u", "key": public_key["ed25519"]}
    if "ecdsaP384" in public_key:
        pub_keys["ecdsa-p384"] = {"format": "spki-der-b64u", "key": public_key["ecdsaP384"]}
    if "mlDsa65" in public_key:
        pub_keys["ml-dsa-65"] = {"format": "fips204-raw-b64u", "key": public_key["mlDsa65"]}
    if "mlDsa87" in public_key:
        pub_keys["ml-dsa-87"] = {"format": "fips204-raw-b64u", "key": public_key["mlDsa87"]}
    entry: dict[str, Any] = {
        "kid": public_key["kid"],
        "principal_type": principal_type,
        "alg": public_key["alg"],
        "status": status,
        "not_before": not_before,
        "not_after": not_after,
        "public_keys": pub_keys,
    }
    if revoked_at is not None:
        entry["revoked_at"] = revoked_at
    if revocation_reason is not None:
        entry["revocation_reason"] = revocation_reason
    return entry


def principal_entry_to_public_key(entry: dict[str, Any]) -> dict[str, Any]:
    pk: dict[str, Any] = {
        "v": CXP_VERSION,
        "kid": entry["kid"],
        "alg": entry["alg"],
        "createdAt": entry["not_before"],
    }
    pks = entry.get("public_keys", {})
    if "ecdsa-p256" in pks:
        pk["ecdsaP256"] = pks["ecdsa-p256"]["key"]
    if "ed25519" in pks:
        pk["ed25519"] = pks["ed25519"]["key"]
    if "ecdsa-p384" in pks:
        pk["ecdsaP384"] = pks["ecdsa-p384"]["key"]
    if "ml-dsa-65" in pks:
        pk["mlDsa65"] = pks["ml-dsa-65"]["key"]
    if "ml-dsa-87" in pks:
        pk["mlDsa87"] = pks["ml-dsa-87"]["key"]
    return pk


def check_monotonic_attenuation(
    parent: dict[str, Any],
    child: dict[str, Any],
) -> tuple[bool, str | None]:
    p_scope = parent["scope"]
    c_scope = child["scope"]
    parent_tools = set(p_scope["allowed_tools"])
    for t in c_scope["allowed_tools"]:
        if t not in parent_tools:
            return False, f"delegation_widening_violation: tool '{t}' not permitted by parent grant"

    parent_envs = set(p_scope["allowed_envs"])
    for e in c_scope["allowed_envs"]:
        if e not in parent_envs:
            return False, f"delegation_widening_violation: env '{e}' not permitted by parent grant"

    if c_scope["max_amount_usd"] > p_scope["max_amount_usd"]:
        return False, "delegation_widening_violation: max_amount_usd exceeds parent"
    if c_scope["max_window_spend_usd"] > p_scope["max_window_spend_usd"]:
        return False, "delegation_widening_violation: max_window_spend_usd exceeds parent"
    if c_scope["max_calls_per_window"] > p_scope["max_calls_per_window"]:
        return False, "delegation_widening_violation: max_calls_per_window exceeds parent"
    child_window = c_scope.get("window_seconds")
    if (
        not isinstance(child_window, int)
        or isinstance(child_window, bool)
        or child_window <= 0
    ):
        return False, "delegation_widening_violation: window_seconds must be positive"
    if child_window < p_scope["window_seconds"]:
        return False, "delegation_widening_violation: window_seconds shorter than parent"

    p_nb = _parse_utc_ms(parent["not_before"])
    p_exp = _parse_utc_ms(parent["expires_at"])
    c_nb = _parse_utc_ms(child["not_before"])
    c_exp = _parse_utc_ms(child["expires_at"])
    if None in (p_nb, p_exp, c_nb, c_exp):
        return False, "delegation_invalid_timestamps"
    if c_nb < p_nb or c_exp > p_exp:  # type: ignore[operator]
        return False, "delegation_widening_violation: child validity window extends outside parent grant"

    if p_scope.get("require_human_quorum") and not c_scope.get("require_human_quorum"):
        return False, "delegation_widening_violation: child cannot disable require_human_quorum"

    parent_constraints = p_scope.get("arg_constraints") or {}
    child_constraints = c_scope.get("arg_constraints") or {}
    for tool in c_scope["allowed_tools"]:
        p_preds = parent_constraints.get(tool) or []
        if not p_preds:
            continue
        c_serialized = {canonicalize(p) for p in (child_constraints.get(tool) or [])}
        for pp in p_preds:
            if canonicalize(pp) not in c_serialized:
                return False, f"delegation_widening_violation: child dropped parent arg_constraint on tool '{tool}'"

    return True, None


def create_delegation_grant(
    issuer_private_key: dict[str, Any],
    subject_kid: str | dict[str, Any],
    scope: dict[str, Any] | None = None,
    grant_id: str | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    if isinstance(subject_kid, dict):
        opts = subject_kid
        subject_kid = opts.get("subjectKid", opts.get("subject_kid"))
        scope = opts.get("scope", scope)
        grant_id = opts.get("grantId", opts.get("grant_id", grant_id))
        not_before = opts.get("notBefore", opts.get("not_before", not_before))
        expires_at = opts.get("expiresAt", opts.get("expires_at", expires_at))
    if not isinstance(subject_kid, str) or not subject_kid:
        raise ValueError("subjectKid is required")
    if scope is None:
        raise ValueError("scope is required")
    now = datetime.now(timezone.utc)
    nb = not_before or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp = expires_at or (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "v": CXP_VERSION,
        "grant_id": grant_id or f"grt_{os.urandom(12).hex()}",
        "issuer_kid": issuer_private_key["kid"],
        "subject_kid": subject_kid,
        "parent_grant_sha256": None,
        "scope": scope,
        "not_before": nb,
        "expires_at": exp,
    }
    signed = sign_canonical_object(CXP_DELEGATION_DOMAIN, body, issuer_private_key)
    return {"body": body, "alg": issuer_private_key["alg"], "sigs": signed["sigs"]}


def attenuate_delegation(
    parent_subject_private_key: dict[str, Any],
    parent_chain: list[dict[str, Any]],
    subject_kid: str,
    scope: dict[str, Any],
    grant_id: str | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
    unsafe_allow_widening_for_test: bool = False,
) -> list[dict[str, Any]]:
    if not parent_chain:
        raise ValueError("parent_chain must contain at least one DelegationGrant")
    if len(parent_chain) >= MAX_DELEGATION_DEPTH:
        raise ValueError(f"Delegation chain exceeds max depth ({MAX_DELEGATION_DEPTH})")
    parent = parent_chain[-1]
    if parent["body"]["subject_kid"] != parent_subject_private_key["kid"]:
        raise ValueError("Signer kid does not match parent subject_kid")
    parent_sha256 = sha256_hex(canonicalize_to_bytes(parent))
    body = {
        "v": CXP_VERSION,
        "grant_id": grant_id or f"grt_{os.urandom(12).hex()}",
        "issuer_kid": parent_subject_private_key["kid"],
        "subject_kid": subject_kid,
        "parent_grant_sha256": parent_sha256,
        "scope": scope,
        "not_before": not_before or parent["body"]["not_before"],
        "expires_at": expires_at or parent["body"]["expires_at"],
    }
    if not unsafe_allow_widening_for_test:
        valid, err = check_monotonic_attenuation(parent["body"], body)
        if not valid:
            raise ValueError(err or "delegation_widening_violation")
    signed = sign_canonical_object(CXP_DELEGATION_DOMAIN, body, parent_subject_private_key)
    return [*parent_chain, {"body": body, "alg": parent_subject_private_key["alg"], "sigs": signed["sigs"]}]


def delegation_grant_sha256(grant: dict[str, Any]) -> str:
    return sha256_hex(canonicalize_to_bytes(grant))


def verify_delegation_chain(
    chain: list[dict[str, Any]],
    directory: dict[str, Any],
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Full cryptographic verification of a delegation chain (all hops)."""
    if not chain:
        return {"valid": False, "error": "missing_delegation_chain"}
    if len(chain) > MAX_DELEGATION_DEPTH:
        return {"valid": False, "error": "delegation_chain_too_deep"}
    now_str = now or now_utc_iso()
    now_ms_parsed = _parse_utc_ms(now_str)
    if now_ms_parsed is None:
        return {"valid": False, "error": "delegation_invalid_now"}
    now_ms = now_ms_parsed
    key_map = {k["kid"]: k for k in directory.get("keys", [])}
    previous_issuer: dict[str, Any] | None = None
    for i, grant in enumerate(chain):
        body = grant.get("body") if isinstance(grant, dict) else None
        if not isinstance(body, dict):
            return {"valid": False, "error": "invalid_delegation_grant"}
        if body.get("v") != CXP_VERSION:
            return {"valid": False, "error": "profile_version_unsupported"}
        issuer = key_map.get(body.get("issuer_kid"))
        if not issuer:
            return {"valid": False, "error": f"unknown_delegation_issuer:{body.get('issuer_kid')}"}
        alg_violation = principal_algorithm_violation(issuer)
        if alg_violation is not None:
            return {"valid": False, "error": alg_violation}
        if grant.get("alg") != issuer["alg"]:
            return {"valid": False, "error": f"delegation_alg_mismatch:{issuer['kid']}"}
        if previous_issuer is not None and (
            algorithm_strength(issuer["alg"]) < algorithm_strength(previous_issuer["alg"])
            or (is_hybrid_algorithm(previous_issuer["alg"]) and not is_hybrid_algorithm(issuer["alg"]))
        ):
            return {"valid": False, "error": "downgrade_forbidden"}
        previous_issuer = issuer
        if i == 0:
            if issuer["principal_type"] != "human":
                return {"valid": False, "error": "delegation_root_must_be_human"}
            if body.get("parent_grant_sha256") is not None:
                return {"valid": False, "error": "delegation_root_invalid_parent"}
        else:
            parent = chain[i - 1]
            parent_body = parent.get("body") if isinstance(parent, dict) else None
            if not isinstance(parent_body, dict):
                return {"valid": False, "error": "invalid_delegation_grant"}
            expected_hash = delegation_grant_sha256(parent)
            if not body.get("parent_grant_sha256") or not _const_eq(
                body["parent_grant_sha256"], expected_hash
            ):
                return {"valid": False, "error": "delegation_parent_hash_mismatch"}
            if body.get("issuer_kid") != parent_body.get("subject_kid"):
                return {"valid": False, "error": "delegation_subject_chain_broken"}
            mono_ok, mono_err = check_monotonic_attenuation(parent_body, body)
            if not mono_ok:
                return {"valid": False, "error": mono_err or "delegation_widening_violation"}
        ok_ep, ep_reason, _ = _evaluate_principal_epoch(issuer, now_ms)
        if not ok_ep:
            return {"valid": False, "error": f"delegation_issuer_{ep_reason}:{issuer['kid']}"}
        g_nb = _parse_utc_ms(body.get("not_before"))
        g_exp = _parse_utc_ms(body.get("expires_at"))
        if g_nb is None or g_exp is None or now_ms < g_nb or now_ms > g_exp:
            return {"valid": False, "error": "delegation_expired_or_not_yet_valid"}
        ver = verify_canonical_object(
            CXP_DELEGATION_DOMAIN,
            body,
            grant.get("sigs"),
            principal_entry_to_public_key(issuer),
        )
        if not ver["valid"]:
            return {"valid": False, "error": f"invalid_delegation_signature:{issuer['kid']}"}
    leaf_body = chain[-1].get("body") if isinstance(chain[-1], dict) else None
    if not isinstance(leaf_body, dict):
        return {"valid": False, "error": "invalid_delegation_grant"}
    leaf_issuer = key_map.get(leaf_body.get("issuer_kid"))
    leaf_alg = str(leaf_issuer["alg"]) if leaf_issuer else ""
    subject = key_map.get(leaf_body.get("subject_kid"))
    if subject is not None:
        subj_violation = principal_algorithm_violation(subject)
        if subj_violation is not None:
            return {"valid": False, "error": subj_violation}
        if (
            algorithm_strength(subject["alg"]) < algorithm_strength(leaf_alg)
            or (is_hybrid_algorithm(leaf_alg) and not is_hybrid_algorithm(subject["alg"]))
        ):
            return {"valid": False, "error": "downgrade_forbidden"}
    return {"valid": True}


def create_execution_mandate(
    executor_private_key: dict[str, Any],
    payload: Any,
    delegation_chain: list[dict[str, Any]] | dict[str, Any] | None = None,
    ttl_seconds: int = 120,
    ts: str | None = None,
    nonce: str | None = None,
    mandate_id: str | None = None,
) -> dict[str, Any]:
    if isinstance(delegation_chain, dict):
        opts = delegation_chain
        delegation_chain = opts.get("delegationChain", opts.get("delegation_chain"))
        ttl_seconds = opts.get("ttlSeconds", opts.get("ttl_seconds", ttl_seconds))
        ts = opts.get("ts", ts)
        nonce = opts.get("nonce", nonce)
        mandate_id = opts.get("mandateId", opts.get("mandate_id", mandate_id))
    mutation = extract_mutation_context(payload)
    ts_str = ts or now_utc_iso()
    ts_ms = _parse_utc_ms(ts_str)
    if ts_ms is None:
        raise ValueError(f"Invalid RFC 3339 UTC ts: {ts_str}")
    exp_dt = datetime.fromtimestamp((ts_ms / 1000.0) + ttl_seconds, tz=timezone.utc)
    body = {
        "v": CXP_VERSION,
        "mandate_id": mandate_id or f"mnd_{os.urandom(12).hex()}",
        "executor_kid": executor_private_key["kid"],
        "mutation_sha256": mutation["mutationSha256"],
        "nonce": nonce or to_b64u(os.urandom(16)),
        "ts": ts_str,
        "expires_at": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    signed = sign_canonical_object(CXP_MANDATE_DOMAIN, body, executor_private_key)
    mandate: dict[str, Any] = {
        "body": body,
        "approvals": [
            {
                "kid": executor_private_key["kid"],
                "alg": executor_private_key["alg"],
                "sigs": signed["sigs"],
            }
        ],
    }
    if delegation_chain is not None:
        mandate["delegation_chain"] = delegation_chain
    return mandate


def cosign_execution_mandate(
    approver_private_key: dict[str, Any], mandate: dict[str, Any]
) -> dict[str, Any]:
    """Adds or replaces an approval on an Execution Mandate by approver kid."""
    signed = sign_canonical_object(
        CXP_MANDATE_DOMAIN, mandate["body"], approver_private_key
    )
    next_approval = {
        "kid": approver_private_key["kid"],
        "alg": approver_private_key["alg"],
        "sigs": signed["sigs"],
    }
    existing = mandate.get("approvals") or []
    out = dict(mandate)
    out["approvals"] = [
        a for a in existing if a.get("kid") != approver_private_key["kid"]
    ] + [next_approval]
    return out


def _evaluate_principal_epoch(entry: dict[str, Any], now_ms: int) -> tuple[bool, str, bool]:
    nb = _parse_utc_ms(entry.get("not_before"))
    na = _parse_utc_ms(entry.get("not_after"))
    if nb is None or na is None:
        return False, "invalid_key_epoch_window", False
    status = entry.get("status")
    if status == "revoked":
        return False, "key_revoked", False
    if status not in ("active", "grace-period"):
        return False, "unknown_key_status", False
    if now_ms < nb:
        return False, "key_not_yet_valid", False
    if now_ms > na:
        return False, "key_expired", False
    if status == "grace-period":
        return True, "accepted_grace_period", True
    return True, "accepted_active", False


def _evaluate_gate_flow(
    payload: Any,
    mandate: dict[str, Any],
    directory: dict[str, Any],
    gate_private_key: dict[str, Any],
    mode: str = "enforce",
    now: str | None = None,
    velocity_tracker: Any = None,
    nonce_store: Any = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    break_glass_human_kids: list[str] | None = None,
    break_glass_threshold: int = 1,
    require_human_quorum_by_default: bool = True,
):
    now_str = now or now_utc_iso()
    now_ms_parsed = _parse_utc_ms(now_str)
    now_ms = now_ms_parsed if now_ms_parsed is not None else int(time.time() * 1000)
    mutation = extract_mutation_context(
        payload,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
    )
    if not isinstance(mandate, dict) or not isinstance(mandate.get("body"), dict):
        mandate = {"body": {}}
    mandate_sha256 = sha256_hex(canonicalize_to_bytes(mandate))
    key_map = {k["kid"]: k for k in directory.get("keys", []) if isinstance(k, dict) and isinstance(k.get("kid"), str)}
    executor_kid = mandate["body"].get("executor_kid")
    if not isinstance(executor_kid, str):
        executor_kid = "unknown"
    executor_entry = key_map.get(executor_kid)
    executor_type = executor_entry["principal_type"] if executor_entry else "unknown"

    def emit(
        allowed: bool,
        reason: str,
        approver_kids: list[str] | None = None,
        grace_used: bool = False,
        break_glass_used: bool = False,
        velocity: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        decision = "ALLOW" if allowed else ("AUDIT_ONLY" if mode == "audit" else "DENY")
        receipt_body = {
            "v": CXP_VERSION,
            "receipt_id": f"rcpt_{os.urandom(12).hex()}",
            "ts": now_str,
            "decision": decision,
            "reason": reason,
            "mode": mode,
            "tool": mutation["tool"],
            "env": mutation["env"],
            "amount_usd": mutation["amountUsd"],
            "executor_kid": executor_kid,
            "executor_type": executor_type,
            "approver_kids": approver_kids or [],
            "mutation_sha256": mutation["mutationSha256"],
            "mandate_sha256": mandate_sha256,
            "gate_kid": gate_private_key["kid"],
            "break_glass_used": break_glass_used,
        }
        signed = sign_canonical_object(CXP_RECEIPT_DOMAIN, receipt_body, gate_private_key)
        receipt = {"body": receipt_body, "alg": gate_private_key["alg"], "sigs": signed["sigs"]}
        receipt_sha256 = sha256_hex(canonicalize_to_bytes(receipt))
        res: dict[str, Any] = {
            "allowed": decision == "ALLOW",
            "decision": decision,
            "reason": reason,
            "gracePeriodUsed": grace_used,
            "breakGlassUsed": break_glass_used,
            "mutation": mutation,
            "receipt": receipt,
            "receiptSha256": receipt_sha256,
        }
        if velocity is not None:
            res["velocity"] = velocity
        return res

    # 0. Emergency lockdown fails closed on everything, including valid in-flight mandates.
    if mode == "lockdown":
        return emit(False, "lockdown_mode")

    if now_ms_parsed is None:
        return emit(False, "invalid_now")

    if not mandate["body"] or not isinstance(mandate["body"].get("executor_kid"), str):
        return emit(False, "malformed_mandate")
    if not isinstance(mandate["body"].get("mutation_sha256"), str) or not isinstance(
        mandate["body"].get("nonce"), str
    ) or not mandate["body"]["nonce"]:
        return emit(False, "malformed_mandate")

    # 0b. Profile version reconciliation (CXP-001 §8.2.1)
    if mandate["body"].get("v") != CXP_VERSION:
        return emit(False, "profile_version_unsupported")

    # 1. Exact RFC 8785 payload hash match
    if not _const_eq(mandate["body"]["mutation_sha256"], mutation["mutationSha256"]):
        return emit(False, "payload_hash_mismatch")

    # 2. Mandate timestamps & TTL
    m_ts = _parse_utc_ms(mandate["body"].get("ts"))
    m_exp = _parse_utc_ms(mandate["body"].get("expires_at"))
    if m_ts is None or m_exp is None or m_exp < m_ts:
        return emit(False, "invalid_mandate_timestamps")
    if now_ms > m_exp:
        return emit(False, "mandate_expired")
    if m_ts > now_ms + 60_000:
        return emit(False, "mandate_future_timestamp")

    # 3. Verify mandate signatures
    grace_used = False
    verified_signers: dict[str, dict[str, Any]] = {}
    approvals = mandate.get("approvals")
    if not isinstance(approvals, list):
        return emit(False, "malformed_mandate")
    for approval in approvals:
        if not isinstance(approval, dict) or not isinstance(approval.get("kid"), str):
            return emit(False, "malformed_mandate")
        entry = key_map.get(approval["kid"])
        if not entry:
            return emit(False, f"unknown_signer_kid:{approval['kid']}")
        if entry["alg"] != approval.get("alg"):
            return emit(False, f"signer_alg_mismatch:{approval['kid']}")
        alg_violation = principal_algorithm_violation(entry)
        if alg_violation is not None:
            return emit(False, alg_violation)
        ok_ep, ep_reason, is_grace = _evaluate_principal_epoch(entry, now_ms)
        if not ok_ep:
            return emit(False, f"{ep_reason}:{approval['kid']}")
        if is_grace:
            grace_used = True
        ver = verify_canonical_object(
            CXP_MANDATE_DOMAIN,
            mandate["body"],
            approval.get("sigs"),
            principal_entry_to_public_key(entry),
        )
        if not ver["valid"]:
            return emit(False, f"invalid_mandate_signature:{approval['kid']}")
        verified_signers[entry["kid"]] = entry

    if executor_kid not in verified_signers:
        return emit(False, "missing_executor_signature")

    # 4. Replay check (only after signatures are authenticated, preventing
    # unauthenticated nonce-burning DoS)
    if nonce_store is not None:
        replayed = yield ("nonce", f"{executor_kid}:{mandate['body']['nonce']}", m_exp, now_ms)
        if replayed:
            return emit(False, "mandate_replay_detected")

    human_approvers = [k["kid"] for k in verified_signers.values() if k["principal_type"] == "human"]
    bg_set = set(break_glass_human_kids or [])
    bg_satisfied = (
        bool(bg_set)
        and isinstance(break_glass_threshold, int)
        and not isinstance(break_glass_threshold, bool)
        and break_glass_threshold > 0
        and len([k for k in human_approvers if k in bg_set]) >= break_glass_threshold
    )

    # 5. Circuit breakers
    breakers = directory.get("circuit_breakers") or []
    for cb in breakers:
        if not cb.get("active"):
            continue
        hit = (
            (cb["scope_type"] == "org" and executor_type != "human")
            or (cb["scope_type"] == "principal_type" and cb["target"] == executor_type)
            or (cb["scope_type"] == "kid" and cb["target"] == executor_kid)
            or (cb["scope_type"] == "tool" and cb["target"] == mutation["tool"])
        )
        if hit and not bg_satisfied:
            return emit(False, f"circuit_breaker_tripped:{cb['scope_type']}:{cb['target']}", human_approvers, grace_used)

    if bg_satisfied and any(cb.get("active") for cb in breakers):
        return emit(True, "authorized_break_glass_quorum", human_approvers, grace_used, True)

    # 6. Delegation chain verification
    chain = mandate.get("delegation_chain") or []
    if chain:
        if len(chain) > MAX_DELEGATION_DEPTH:
            return emit(False, "delegation_chain_too_deep")

        root_issuer: dict[str, Any] | None = None
        previous_issuer: dict[str, Any] | None = None
        for i, grant in enumerate(chain):
            if not isinstance(grant, dict) or not isinstance(grant.get("body"), dict):
                return emit(False, "invalid_delegation_grant")
            grant_body = grant["body"]
            if grant_body.get("v") != CXP_VERSION:
                return emit(False, "profile_version_unsupported")
            issuer = key_map.get(grant_body.get("issuer_kid"))
            if not issuer:
                return emit(False, f"unknown_delegation_issuer:{grant_body.get('issuer_kid')}")
            issuer_alg_violation = principal_algorithm_violation(issuer)
            if issuer_alg_violation is not None:
                return emit(False, issuer_alg_violation)
            if grant.get("alg") != issuer["alg"]:
                return emit(False, f"delegation_alg_mismatch:{issuer['kid']}")
            if previous_issuer is not None and (
                algorithm_strength(issuer["alg"]) < algorithm_strength(previous_issuer["alg"])
                or (is_hybrid_algorithm(previous_issuer["alg"]) and not is_hybrid_algorithm(issuer["alg"]))
            ):
                return emit(False, "downgrade_forbidden")
            previous_issuer = issuer
            if i == 0:
                root_issuer = issuer
                if issuer["principal_type"] != "human":
                    return emit(False, "delegation_root_must_be_human")
                if grant_body.get("parent_grant_sha256") is not None:
                    return emit(False, "delegation_root_invalid_parent")
            else:
                parent = chain[i - 1]
                parent_body = parent.get("body") if isinstance(parent, dict) else None
                if not isinstance(parent_body, dict):
                    return emit(False, "invalid_delegation_grant")
                expected_hash = sha256_hex(canonicalize_to_bytes(parent))
                if not grant_body.get("parent_grant_sha256") or not _const_eq(
                    grant_body["parent_grant_sha256"], expected_hash
                ):
                    return emit(False, "delegation_parent_hash_mismatch")
                if grant_body.get("issuer_kid") != parent_body.get("subject_kid"):
                    return emit(False, "delegation_subject_chain_broken")
                mono_ok, mono_err = check_monotonic_attenuation(parent_body, grant_body)
                if not mono_ok:
                    return emit(False, mono_err or "delegation_widening_violation")

            ok_ep, ep_reason, is_grace = _evaluate_principal_epoch(issuer, now_ms)
            if not ok_ep:
                return emit(False, f"delegation_issuer_{ep_reason}:{issuer['kid']}")
            if is_grace:
                grace_used = True

            g_nb = _parse_utc_ms(grant_body.get("not_before"))
            g_exp = _parse_utc_ms(grant_body.get("expires_at"))
            if g_nb is None or g_exp is None or now_ms < g_nb or now_ms > g_exp:
                return emit(False, "delegation_expired_or_not_yet_valid")

            ver = verify_canonical_object(
                CXP_DELEGATION_DOMAIN,
                grant_body,
                grant.get("sigs"),
                principal_entry_to_public_key(issuer),
            )
            if not ver["valid"]:
                return emit(False, f"invalid_delegation_signature:{issuer['kid']}")

        leaf_grant = chain[-1]
        if not isinstance(leaf_grant, dict) or not isinstance(leaf_grant.get("body"), dict):
            return emit(False, "invalid_delegation_grant")
        leaf_issuer = key_map.get(leaf_grant["body"].get("issuer_kid"))
        if leaf_issuer is None:
            return emit(False, "unknown_delegation_issuer")
        if executor_entry is not None:
            if (
                algorithm_strength(executor_entry["alg"]) < algorithm_strength(leaf_issuer["alg"])
                or (
                    is_hybrid_algorithm(leaf_issuer["alg"])
                    and not is_hybrid_algorithm(executor_entry["alg"])
                )
            ):
                return emit(False, "downgrade_forbidden")
        if leaf_grant["body"].get("subject_kid") != executor_kid:
            return emit(False, "delegation_subject_mismatch")

        eff = leaf_grant["body"]["scope"]
        all_approvers = list(dict.fromkeys(([root_issuer["kid"]] if root_issuer else []) + human_approvers))

        if mutation.get("contractViolation"):
            return emit(False, mutation["contractViolation"], all_approvers, grace_used)
        if mutation["tool"] not in eff["allowed_tools"]:
            return emit(False, "tool_not_allowed", all_approvers, grace_used)

        contract = lookup_tool_policy_contract(tool_policies, mutation["tool"])
        should_check_env = (contract is None) or (contract.env_path is not None) or (mutation["env"] != "unspecified")
        if should_check_env and mutation["env"] not in eff["allowed_envs"]:
            return emit(False, "env_not_allowed", all_approvers, grace_used)
        if mutation["amountUsd"] > eff["max_amount_usd"] + 1e-9:
            return emit(False, "amount_cap_exceeded", all_approvers, grace_used)

        for pred in (eff.get("arg_constraints") or {}).get(mutation["tool"], []):
            ok_p, p_err = evaluate_argument_predicate(mutation["args"], pred)
            if not ok_p:
                return emit(False, p_err or "policy_predicate_failed", all_approvers, grace_used)

        if eff.get("require_human_quorum") and not human_approvers:
            return emit(False, "human_quorum_required", all_approvers, grace_used)

        vel_summary = None
        if velocity_tracker is not None:
            bucket_key = f"grant:{chain[0]['body']['grant_id']}"
            vel = yield (
                "velocity",
                bucket_key,
                mutation["amountUsd"],
                eff["window_seconds"],
                eff["max_window_spend_usd"],
                eff["max_calls_per_window"],
                now_ms,
            )
            vel_summary = {"windowSpendUsd": vel["currentSpendUsd"], "windowCalls": vel["currentCalls"]}
            if not vel["allowed"]:
                return emit(False, vel["reason"], all_approvers, grace_used, False, vel_summary)

        return emit(True, "authorized_delegation", all_approvers, grace_used, False, vel_summary)

    # 7. No delegation chain
    if mutation.get("contractViolation"):
        return emit(False, mutation["contractViolation"], human_approvers, grace_used)
    if executor_type == "ai-agent":
        return emit(False, "ai_agent_requires_delegation_grant")
    if require_human_quorum_by_default and executor_type != "human" and not human_approvers:
        return emit(False, "human_quorum_required")
    return emit(True, "authorized_quorum", human_approvers, grace_used)


def _store_method(obj: Any, snake: str, camel: str) -> Any:
    method = getattr(obj, snake, None)
    if method is None:
        method = getattr(obj, camel, None)
    if method is None:
        raise AttributeError(f"Store {type(obj).__name__} has neither {snake} nor {camel}")
    return method


def evaluate_gate(
    payload: Any,
    mandate: dict[str, Any],
    directory: dict[str, Any],
    gate_private_key: dict[str, Any],
    mode: str = "enforce",
    now: str | None = None,
    velocity_tracker: Any = None,
    nonce_store: Any = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    break_glass_human_kids: list[str] | None = None,
    break_glass_threshold: int = 1,
    require_human_quorum_by_default: bool = True,
) -> dict[str, Any]:
    """Synchronous gate evaluation (see ``evaluate_gate_async`` for async stores)."""
    flow = _evaluate_gate_flow(
        payload,
        mandate,
        directory,
        gate_private_key,
        mode=mode,
        now=now,
        velocity_tracker=velocity_tracker,
        nonce_store=nonce_store,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
        break_glass_human_kids=break_glass_human_kids,
        break_glass_threshold=break_glass_threshold,
        require_human_quorum_by_default=require_human_quorum_by_default,
    )
    try:
        step = next(flow)
    except StopIteration as stop:
        return stop.value
    while True:
        if step[0] == "nonce":
            _, key, expires_at_ms, now_ms = step
            result = _store_method(nonce_store, "has_and_mark", "hasAndMark")(
                key, expires_at_ms, now_ms
            )
        else:
            _, bucket_key, amount_usd, window_seconds, max_spend, max_calls, now_ms = step
            result = _store_method(velocity_tracker, "check_and_reserve", "checkAndReserve")(
                bucket_key,
                amount_usd,
                window_seconds,
                max_spend,
                max_calls,
                now_ms,
            )
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError("Async store used with evaluate_gate; use evaluate_gate_async instead")
        try:
            step = flow.send(result)
        except StopIteration as stop:
            return stop.value


async def evaluate_gate_async(
    payload: Any,
    mandate: dict[str, Any],
    directory: dict[str, Any],
    gate_private_key: dict[str, Any],
    mode: str = "enforce",
    now: str | None = None,
    velocity_tracker: Any = None,
    nonce_store: Any = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    break_glass_human_kids: list[str] | None = None,
    break_glass_threshold: int = 1,
    require_human_quorum_by_default: bool = True,
) -> dict[str, Any]:
    """Async gate evaluation accepting sync or awaitable nonce/velocity stores."""
    flow = _evaluate_gate_flow(
        payload,
        mandate,
        directory,
        gate_private_key,
        mode=mode,
        now=now,
        velocity_tracker=velocity_tracker,
        nonce_store=nonce_store,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
        break_glass_human_kids=break_glass_human_kids,
        break_glass_threshold=break_glass_threshold,
        require_human_quorum_by_default=require_human_quorum_by_default,
    )
    try:
        step = next(flow)
    except StopIteration as stop:
        return stop.value
    while True:
        if step[0] == "nonce":
            _, key, expires_at_ms, now_ms = step
            result = _store_method(nonce_store, "has_and_mark", "hasAndMark")(
                key, expires_at_ms, now_ms
            )
        else:
            _, bucket_key, amount_usd, window_seconds, max_spend, max_calls, now_ms = step
            result = _store_method(velocity_tracker, "check_and_reserve", "checkAndReserve")(
                bucket_key,
                amount_usd,
                window_seconds,
                max_spend,
                max_calls,
                now_ms,
            )
        if inspect.isawaitable(result):
            result = await result
        try:
            step = flow.send(result)
        except StopIteration as stop:
            return stop.value


def verify_execution_receipt(receipt: dict[str, Any], gate_public_key: dict[str, Any]) -> dict[str, Any]:
    if receipt["body"]["gate_kid"] != gate_public_key["kid"]:
        return {"valid": False, "error": "gate_kid_mismatch"}
    if receipt["alg"] != gate_public_key["alg"] or not is_hybrid_algorithm(gate_public_key["alg"]):
        return {"valid": False, "error": "gate_alg_mismatch"}
    ver = verify_canonical_object(CXP_RECEIPT_DOMAIN, receipt["body"], receipt["sigs"], gate_public_key)
    if not ver["valid"]:
        return {"valid": False, "error": ver.get("error")}
    return {"valid": True, "receiptSha256": sha256_hex(canonicalize_to_bytes(receipt))}


def evaluate_audit_unsigned_call(
    payload: Any,
    gate_private_key: dict[str, Any],
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    now_str = now or now_utc_iso()
    mutation = extract_mutation_context(
        payload,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
    )
    reason = (
        f"audit_would_block:missing_cxp_mandate+{mutation['contractViolation']}"
        if mutation.get("contractViolation")
        else "audit_would_block:missing_cxp_mandate"
    )
    receipt_body = {
        "v": CXP_VERSION,
        "receipt_id": f"rcpt_{os.urandom(12).hex()}",
        "ts": now_str,
        "decision": "AUDIT_ONLY",
        "reason": reason,
        "mode": "audit",
        "tool": mutation["tool"],
        "env": mutation["env"],
        "amount_usd": mutation["amountUsd"],
        "executor_kid": "unsigned_caller",
        "executor_type": "unknown",
        "approver_kids": [],
        "mutation_sha256": mutation["mutationSha256"],
        "mandate_sha256": "0" * 64,
        "gate_kid": gate_private_key["kid"],
        "break_glass_used": False,
    }
    signed = sign_canonical_object(CXP_RECEIPT_DOMAIN, receipt_body, gate_private_key)
    receipt = {"body": receipt_body, "alg": gate_private_key["alg"], "sigs": signed["sigs"]}
    return {
        "allowed": False,
        "decision": "AUDIT_ONLY",
        "reason": reason,
        "gracePeriodUsed": False,
        "breakGlassUsed": False,
        "mutation": mutation,
        "receipt": receipt,
        "receiptSha256": sha256_hex(canonicalize_to_bytes(receipt)),
    }


def evaluate_rejected_call(
    payload: Any,
    gate_private_key: dict[str, Any],
    *,
    reason: str,
    mode: str = "enforce",
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    """Signed fail-closed rejection for unsigned, batch, or malformed requests."""
    now_str = now or now_utc_iso()
    mutation = extract_mutation_context(
        payload,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
    )
    decision = "AUDIT_ONLY" if mode == "audit" else "DENY"
    resolved_reason = (
        f"audit_would_block:{reason}"
        if mode == "audit" and not reason.startswith("audit_would_block")
        else reason
    )
    receipt_body = {
        "v": CXP_VERSION,
        "receipt_id": f"rcpt_{os.urandom(12).hex()}",
        "ts": now_str,
        "decision": decision,
        "reason": resolved_reason,
        "mode": mode,
        "tool": mutation["tool"],
        "env": mutation["env"],
        "amount_usd": mutation["amountUsd"],
        "executor_kid": "unsigned_caller",
        "executor_type": "unknown",
        "approver_kids": [],
        "mutation_sha256": mutation["mutationSha256"],
        "mandate_sha256": "0" * 64,
        "gate_kid": gate_private_key["kid"],
        "break_glass_used": False,
    }
    signed = sign_canonical_object(CXP_RECEIPT_DOMAIN, receipt_body, gate_private_key)
    receipt = {"body": receipt_body, "alg": gate_private_key["alg"], "sigs": signed["sigs"]}
    return {
        "allowed": False,
        "decision": decision,
        "reason": resolved_reason,
        "gracePeriodUsed": False,
        "breakGlassUsed": False,
        "mutation": mutation,
        "receipt": receipt,
        "receiptSha256": sha256_hex(canonicalize_to_bytes(receipt)),
    }


def evaluate_missing_mandate(
    payload: Any,
    gate_private_key: dict[str, Any],
    *,
    mode: str = "enforce",
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    """Server-side call without an Execution Mandate: deny (or audit) fail-closed."""
    if mode == "audit":
        return evaluate_audit_unsigned_call(
            payload,
            gate_private_key,
            tool_policies=tool_policies,
            require_tool_policy_contract=require_tool_policy_contract,
            now=now,
        )
    reason = "lockdown_mode" if mode == "lockdown" else "missing_cxp_mandate"
    return evaluate_rejected_call(
        payload,
        gate_private_key,
        reason=reason,
        mode=mode,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
        now=now,
    )


def process_stdio_mcp_line(
    line: str,
    get_directory: Any,
    gate_private_key: dict[str, Any] | None = None,
    mode: str = "audit",
    velocity_tracker: Any = None,
    nonce_store: Any = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    blast_radius: AuditBlastRadiusTracker | None = None,
    break_glass_human_kids: list[str] | None = None,
    on_receipt: Any = None,
) -> dict[str, Any]:
    if isinstance(get_directory, dict) and gate_private_key is None:
        return asyncio.run(process_stdio_mcp_line_async(line, get_directory))
    trimmed = line.strip()
    if not trimmed:
        return {}

    def reject_envelope(reason: str) -> dict[str, Any]:
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {reason}",
                        "data": {"decision": "DENY", "reason": reason},
                    },
                }
            )
        }

    try:
        parsed = parse_json_strict(trimmed)
    except Exception:
        if mode == "audit":
            return {"forwardLine": line}
        return reject_envelope("invalid_json")

    if parsed is None or not isinstance(parsed, (dict, list)):
        if mode == "audit":
            return {"forwardLine": json.dumps(parsed) if parsed is not None else line}
        return reject_envelope("invalid_json")

    if isinstance(parsed, list):
        if mode == "audit":
            return {"forwardLine": json.dumps(parsed)}
        return reject_envelope("jsonrpc_batch_not_supported")

    if not isinstance(parsed, dict):
        if mode == "audit":
            return {"forwardLine": line}
        return reject_envelope("invalid_json")

    method = parsed.get("method")
    if parsed.get("jsonrpc") == "2.0" and isinstance(method, str):
        if method.startswith("notifications/") or method in MCP_NON_MUTATING_PASSTHROUGH_METHODS:
            if mode == "lockdown":
                return reject_envelope("lockdown_mode")
            return {"forwardLine": json.dumps(parsed)}

    if method != "tools/call":
        if mode == "lockdown":
            return reject_envelope("lockdown_mode")
        return {"forwardLine": json.dumps(parsed)}

    rpc_id = parsed.get("id")
    mandate = None
    payload = parsed
    params = parsed.get("params")
    if isinstance(params, dict) and isinstance(params.get("_meta"), dict) and "cxp_mandate" in params["_meta"]:
        params_copy = dict(params)
        meta_copy = dict(params_copy["_meta"])
        mandate = meta_copy.pop("cxp_mandate")
        if meta_copy:
            params_copy["_meta"] = meta_copy
        else:
            params_copy.pop("_meta", None)
        payload = {**parsed, "params": params_copy}

    if mandate is None:
        if mode == "audit":
            res = evaluate_audit_unsigned_call(
                payload,
                gate_private_key,
                tool_policies=tool_policies,
                require_tool_policy_contract=require_tool_policy_contract,
            )
            if blast_radius is not None:
                blast_radius.record(
                    {
                        "ts": res["receipt"]["body"]["ts"],
                        "tool": res["mutation"]["tool"],
                        "env": res["mutation"]["env"],
                        "amountUsd": res["mutation"]["amountUsd"],
                        "signed": False,
                        "contractApplied": res["mutation"]["contractApplied"],
                        "wouldBlock": True,
                        "wouldBlockReason": res["reason"],
                        "mutationSha256": res["mutation"]["mutationSha256"],
                        "receiptSha256": res["receiptSha256"],
                    }
                )
            _notify_receipt(on_receipt, res)
            return {"forwardLine": json.dumps(payload), "result": res}
        deny_reason = "lockdown_mode" if mode == "lockdown" else "missing_cxp_mandate"
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {deny_reason}",
                        "data": {"decision": "DENY", "reason": deny_reason},
                    },
                }
            )
        }

    res = evaluate_gate(
        payload=payload,
        mandate=mandate,
        directory=get_directory(),
        gate_private_key=gate_private_key,
        mode=mode,
        velocity_tracker=velocity_tracker,
        nonce_store=nonce_store,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
        break_glass_human_kids=break_glass_human_kids,
    )
    if blast_radius is not None:
        blast_radius.record(
            {
                "ts": res["receipt"]["body"]["ts"],
                "tool": res["mutation"]["tool"],
                "env": res["mutation"]["env"],
                "amountUsd": res["mutation"]["amountUsd"],
                "signed": True,
                "contractApplied": res["mutation"]["contractApplied"],
                "wouldBlock": not res["allowed"],
                "wouldBlockReason": None if res["allowed"] else res["reason"],
                "mutationSha256": res["mutation"]["mutationSha256"],
                "receiptSha256": res["receiptSha256"],
            }
        )
    _notify_receipt(on_receipt, res)

    if not res["allowed"] and res["decision"] == "DENY":
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {res['reason']}",
                        "data": {
                            "decision": "DENY",
                            "reason": res["reason"],
                            "receipt_sha256": res["receiptSha256"],
                            "receipt": res["receipt"],
                        },
                    },
                }
            ),
            "result": res,
        }

    return {"forwardLine": json.dumps(payload), "result": res}


def run_stdio_mcp_proxy(
    command: list[str],
    get_directory: Callable[[], dict[str, Any]],
    gate_private_key: dict[str, Any],
    mode: str = "audit",
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    report_path: str | None = None,
) -> int:
    """Spawns a local MCP stdio server and gates all JSON-RPC 2.0 tool calls transparently."""
    blast_radius = AuditBlastRadiusTracker()
    velocity = InMemoryVelocityTracker()
    nonces = InMemoryNonceStore()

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

    t = threading.Thread(target=_pump_stdout, daemon=True)
    t.start()

    try:
        for line in sys.stdin:
            dec = process_stdio_mcp_line(
                line,
                get_directory=get_directory,
                gate_private_key=gate_private_key,
                mode=mode,
                velocity_tracker=velocity,
                nonce_store=nonces,
                tool_policies=tool_policies,
                blast_radius=blast_radius,
            )
            if "blockResponseLine" in dec:
                sys.stdout.write(dec["blockResponseLine"] + "\n")
                sys.stdout.flush()
            elif "forwardLine" in dec:
                proc.stdin.write(dec["forwardLine"] + "\n")
                proc.stdin.flush()
    finally:
        proc.stdin.close()
        code = proc.wait()
        t.join(timeout=2.0)
        summary = blast_radius.report(mode)
        if report_path:
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump(summary, fh, indent=2)
        sys.stderr.write(f"[cxp-gate-py stdio] blast-radius: {json.dumps(summary)}\n")
    return code


# ---------------------------------------------------------------------------
# JS parity: MCP passthrough, compact mandate headers, proxy/sidecar/gateway
# ---------------------------------------------------------------------------

class _AttrMap(dict):
    """Dictionary with attribute access for JS-shaped return objects."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _option(options: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(options, dict):
            if name in options:
                return options[name]
        elif hasattr(options, name):
            return getattr(options, name)
    return default


def is_mcp_passthrough_message(parsed: Any) -> bool:
    if not isinstance(parsed, dict) or parsed.get("jsonrpc") != "2.0":
        return False
    method = parsed.get("method")
    if not isinstance(method, str):
        return False
    if method.startswith("notifications/"):
        return True
    return method in MCP_NON_MUTATING_PASSTHROUGH_METHODS


def build_compact_mandate_headers(mandate: dict[str, Any]) -> dict[str, Any]:
    mandate_sha256 = sha256_hex(canonicalize_to_bytes(mandate))
    headers = {
        "X-CXP-Version": CXP_VERSION,
        "X-CXP-Mandate-SHA256": mandate_sha256,
        "X-CXP-Principal": mandate["body"]["executor_kid"],
    }
    header_bytes = sum(
        len(f"{k}: {v}\r\n".encode("utf-8")) for k, v in headers.items()
    )
    return {"headers": headers, "headerBytes": header_bytes}


def attach_mandate_to_payload(
    executor_private_key: dict[str, Any],
    payload: Any,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    delegation_chain = opts.get("delegationChain", opts.get("delegation_chain"))
    ttl_seconds = opts.get("ttlSeconds", opts.get("ttl_seconds"))
    mandate = create_execution_mandate(
        executor_private_key,
        payload,
        delegation_chain=delegation_chain,
        ttl_seconds=ttl_seconds if ttl_seconds is not None else 120,
    )
    compact = build_compact_mandate_headers(mandate)
    if isinstance(payload, dict) and payload.get("jsonrpc") == "2.0":
        obj = dict(payload)
        params = obj.get("params")
        params = dict(params) if isinstance(params, dict) else {}
        existing_meta = params.get("_meta")
        meta = dict(existing_meta) if isinstance(existing_meta, dict) else {}
        meta["cxp_mandate"] = mandate
        params["_meta"] = meta
        obj["params"] = params
        return {
            "signedBody": obj,
            "mandate": mandate,
            "compactHeaders": compact["headers"],
            "headerBytes": compact["headerBytes"],
        }
    return {
        "signedBody": {"payload": payload, "cxp_mandate": mandate},
        "mandate": mandate,
        "compactHeaders": compact["headers"],
        "headerBytes": compact["headerBytes"],
    }


def unwrap_payload_and_mandate(parsed: Any) -> dict[str, Any]:
    if not isinstance(parsed, dict):
        return {"payload": parsed, "mandate": None, "isMcpJsonRpc": False}
    if "payload" in parsed and "cxp_mandate" in parsed:
        inner = parsed.get("payload")
        is_mcp = isinstance(inner, dict) and inner.get("jsonrpc") == "2.0"
        out: dict[str, Any] = {
            "payload": inner,
            "mandate": parsed.get("cxp_mandate"),
            "isMcpJsonRpc": is_mcp,
        }
        if is_mcp and isinstance(inner, dict) and "id" in inner:
            out["rpcId"] = inner.get("id")
        return out
    if parsed.get("jsonrpc") == "2.0":
        out = {
            "payload": parsed,
            "mandate": None,
            "isMcpJsonRpc": True,
        }
        if "id" in parsed:
            out["rpcId"] = parsed.get("id")
        params = parsed.get("params")
        if isinstance(params, dict):
            meta = params.get("_meta")
            if isinstance(meta, dict) and "cxp_mandate" in meta:
                params_copy = dict(params)
                meta_copy = dict(meta)
                mandate = meta_copy.pop("cxp_mandate")
                if meta_copy:
                    params_copy["_meta"] = meta_copy
                else:
                    params_copy.pop("_meta", None)
                out["payload"] = {**parsed, "params": params_copy}
                out["mandate"] = mandate
        return out
    return {"payload": parsed, "mandate": None, "isMcpJsonRpc": False}


def _json_bytes(obj: Any, pretty: bool = False) -> bytes:
    if pretty:
        return json.dumps(obj, indent=2, ensure_ascii=False).encode("utf-8")
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _strip_header_control(value: Any) -> str:
    text = value if isinstance(value, str) else str(value)
    return text.replace("\r", "").replace("\n", "").replace("\x00", "")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _validate_request_target(req_url: str) -> None:
    if not isinstance(req_url, str) or not req_url.startswith("/"):
        raise ValueError("invalid_request_target")
    if req_url.startswith("//") or "@" in req_url or "\\" in req_url:
        raise ValueError("invalid_request_target")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in req_url):
        raise ValueError("invalid_request_target")


def _http_forward(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
    max_response_bytes: int = 1024 * 1024,
) -> tuple[int, dict[str, str], bytes]:
    safe_headers = {
        k: _strip_header_control(v)
        for k, v in (headers or {}).items()
        if not any(ch in str(k) for ch in "\r\n\x00")
    }
    req = urllib.request.Request(
        url,
        data=body if method not in ("GET", "HEAD") else None,
        method=method,
        headers=safe_headers,
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                raise ValueError("upstream_response_too_large")
            hdrs = {k.lower(): _strip_header_control(v) for k, v in resp.headers.items()}
            return int(resp.status), hdrs, data
    except urllib.error.HTTPError as exc:
        data = exc.read(max_response_bytes + 1)
        if len(data) > max_response_bytes:
            raise ValueError("upstream_response_too_large") from exc
        hdrs = {k.lower(): _strip_header_control(v) for k, v in (exc.headers or {}).items()}
        return int(exc.code), hdrs, data


class _PayloadTooLarge(Exception):
    pass


def _make_handler(dispatch: Callable[[BaseHTTPRequestHandler], None]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            return

        def do_GET(self) -> None:  # noqa: N802
            dispatch(self)

        def do_POST(self) -> None:  # noqa: N802
            dispatch(self)

        def do_DELETE(self) -> None:  # noqa: N802
            dispatch(self)

        def do_PUT(self) -> None:  # noqa: N802
            dispatch(self)

        def do_PATCH(self) -> None:  # noqa: N802
            dispatch(self)

        def send_json(
            self,
            status: int,
            obj: Any,
            headers: dict[str, str] | None = None,
            pretty: bool = False,
        ) -> None:
            body = _json_bytes(obj, pretty=pretty)
            self.send_bytes(
                status,
                body,
                {
                    "Content-Type": "application/json; charset=utf-8",
                    **(headers or {}),
                },
            )

        def send_bytes(
            self, status: int, body: bytes, headers: dict[str, str] | None = None
        ) -> None:
            merged = dict(headers or {})
            if not any(k.lower() == "content-length" for k in merged):
                merged["Content-Length"] = str(len(body))
            self.send_response(status)
            for k, v in merged.items():
                self.send_header(_strip_header_control(k), _strip_header_control(v))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def read_body(self, max_bytes: int = 1024 * 1024) -> bytes:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                chunks: list[bytes] = []
                total = 0
                while True:
                    size_line = self.rfile.readline(1025)
                    if not size_line.endswith(b"\r\n") or len(size_line) > 1024:
                        raise ValueError("invalid_chunk_size")
                    size_part = size_line[:-2].split(b";", 1)[0].strip()
                    if not re.fullmatch(rb"[0-9A-Fa-f]+", size_part):
                        raise ValueError("invalid_chunk_size")
                    size = int(size_part, 16)
                    if size == 0:
                        trailer = self.rfile.readline(8193)
                        if trailer not in (b"\r\n", b"\n"):
                            raise ValueError("invalid_chunk_trailer")
                        break
                    total += size
                    if total > max_bytes:
                        raise _PayloadTooLarge()
                    data = self.rfile.read(size)
                    if len(data) != size:
                        raise ValueError("invalid_chunk_data")
                    chunks.append(data)
                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError("invalid_chunk_terminator")
                return b"".join(chunks)
            length_raw = self.headers.get("Content-Length")
            if not length_raw:
                return b""
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("invalid_content_length") from exc
            if length < 0:
                raise ValueError("invalid_content_length")
            if length > max_bytes:
                raise _PayloadTooLarge()
            return self.rfile.read(length) if length > 0 else b""

    return Handler


async def _resolve_directory_async(get_directory: Any) -> dict[str, Any]:
    value = get_directory() if callable(get_directory) else get_directory
    if inspect.isawaitable(value):
        value = await value
    return value


def _request_headers_for_upstream(handler: BaseHTTPRequestHandler, include_last_event: bool = False) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    accept = handler.headers.get("Accept")
    if accept is not None:
        hdrs["Accept"] = accept
    session = handler.headers.get("Mcp-Session-Id")
    if session is not None:
        hdrs["Mcp-Session-Id"] = session
    if include_last_event:
        last = handler.headers.get("Last-Event-ID")
        if last is not None:
            hdrs["Last-Event-ID"] = last
    return hdrs


def _upstream_content_type(up_headers: dict[str, str]) -> str:
    return up_headers.get("content-type") or "application/json; charset=utf-8"


def _record_result(
    blast_radius: AuditBlastRadiusTracker,
    result: dict[str, Any],
    signed: bool,
) -> None:
    mutation = result["mutation"]
    blast_radius.record(
        {
            "ts": result["receipt"]["body"]["ts"],
            "tool": mutation["tool"],
            "env": mutation["env"],
            "amountUsd": mutation["amountUsd"],
            "signed": signed,
            "contractApplied": mutation["contractApplied"],
            "wouldBlock": not result["allowed"],
            "wouldBlockReason": None if result["allowed"] else result["reason"],
            "mutationSha256": mutation["mutationSha256"],
            "receiptSha256": result["receiptSha256"],
        }
    )


def _notify_receipt(on_receipt: Any, result: dict[str, Any]) -> None:
    if callable(on_receipt):
        on_receipt(result)


def _mcp_deny_body(
    is_mcp: bool,
    rpc_id: Any,
    reason: str,
    message_prefix: str = "CXP Gate DENY",
    receipt_sha256: str | None = None,
    receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {"decision": "DENY", "reason": reason}
    if receipt_sha256 is not None:
        data["receipt_sha256"] = receipt_sha256
    if receipt is not None:
        data["receipt"] = receipt
    if is_mcp:
        return {
            "jsonrpc": "2.0",
            "id": rpc_id if rpc_id is not None else None,
            "error": {
                "code": -32003,
                "message": f"{message_prefix}: {reason}",
                "data": data,
            },
        }
    out: dict[str, Any] = {"decision": "DENY", "reason": reason}
    if receipt_sha256 is not None:
        out["receipt_sha256"] = receipt_sha256
    if receipt is not None:
        out["receipt"] = receipt
    return out


def _server_bind_options(options: Any) -> tuple[str, int]:
    host = _option(options, "host", default="127.0.0.1")
    port = _option(options, "port", default=0)
    return str(host), int(port if port is not None else 0)


def create_gate_proxy_server(options: Any) -> ThreadingHTTPServer:
    """Creates the CXP Gate MCP Streamable HTTP proxy server (Python stdlib HTTP)."""
    mode = _option(options, "mode", default="enforce") or "enforce"
    velocity_tracker = _option(options, "velocityTracker", "velocity_tracker")
    if velocity_tracker is None:
        velocity_tracker = InMemoryVelocityTracker()
    nonce_store = _option(options, "nonceStore", "nonce_store")
    if nonce_store is None:
        nonce_store = InMemoryNonceStore()
    blast_radius = _option(options, "blastRadiusTracker", "blast_radius_tracker")
    if blast_radius is None:
        blast_radius = AuditBlastRadiusTracker()
    gate_key = _option(options, "gatePrivateKey", "gate_private_key")
    upstream_base = str(_option(options, "upstreamUrl", "upstream_url")).rstrip("/")
    get_directory = _option(options, "getDirectory", "get_directory")
    tool_policies = _option(options, "toolPolicies", "tool_policies")
    require_contract = _option(options, "requireToolPolicyContract", "require_tool_policy_contract")
    break_kids = _option(options, "breakGlassHumanKids", "break_glass_human_kids")
    on_receipt = _option(options, "onReceipt", "on_receipt")
    max_bytes = 1024 * 1024

    async def handle(h: BaseHTTPRequestHandler) -> None:
        try:
            req_url = h.path or "/"
            method = h.command
            try:
                _validate_request_target(req_url)
            except ValueError:
                h.send_json(400, {"error": "invalid_request_target"})
                return
            if req_url == "/healthz" and method == "GET":
                h.send_json(200, {"status": "ok", "component": "cxp-gate-proxy", "mode": mode, "v": CXP_VERSION})
                return
            if req_url == "/_cxp/blast-radius" and method == "GET":
                h.send_json(200, blast_radius.report(mode), pretty=True)
                return
            if req_url == "/_cxp/inferred-policies" and method == "GET":
                h.send_json(200, blast_radius.get_inferred_policies_snapshot(), pretty=True)
                return
            if method in ("GET", "DELETE"):
                if mode == "lockdown":
                    h.send_json(
                        403,
                        {"error": "lockdown_mode", "decision": "DENY", "reason": "lockdown_mode"},
                        headers={"X-CXP-Decision": "DENY", "X-CXP-Reason": "lockdown_mode"},
                    )
                    return
                fwd = _request_headers_for_upstream(h, include_last_event=True)
                status, up_hdrs, body = _http_forward(method, f"{upstream_base}{req_url}", fwd)
                out = {"Content-Type": _upstream_content_type(up_hdrs)}
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out)
                return
            if method != "POST":
                h.send_json(
                    405,
                    {
                        "error": "method_not_allowed",
                        "message": "Use POST, GET, or DELETE for MCP Streamable HTTP",
                    },
                )
                return
            try:
                raw = h.read_body(max_bytes)
            except _PayloadTooLarge:
                h.send_json(413, {"error": "payload_too_large"})
                return
            except ValueError:
                h.send_json(400, {"error": "invalid_json"})
                return
            try:
                parsed = parse_json_strict(raw)
            except Exception:
                h.send_json(400, {"error": "invalid_json"})
                return
            session_hdr = {}
            sid_in = h.headers.get("Mcp-Session-Id")
            if sid_in is not None:
                session_hdr["Mcp-Session-Id"] = sid_in
            accept_hdr = {}
            accept_in = h.headers.get("Accept")
            if accept_in is not None:
                accept_hdr["Accept"] = accept_in
            if is_mcp_passthrough_message(parsed):
                status, up_hdrs, body = _http_forward(
                    "POST",
                    f"{upstream_base}{req_url}",
                    {"Content-Type": "application/json", **accept_hdr, **session_hdr},
                    _json_bytes(parsed),
                )
                if isinstance(parsed, dict) and parsed.get("method") == "tools/list" and 200 <= status < 300:
                    try:
                        list_resp = parse_json_strict(body)
                        tools = (list_resp.get("result") or {}).get("tools")
                        if isinstance(tools, list):
                            blast_radius.ingest_tool_schemas(tools)
                    except Exception:
                        pass
                out = {"Content-Type": _upstream_content_type(up_hdrs), "X-CXP-Decision": "PASSTHROUGH"}
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out)
                return
            unwrapped = unwrap_payload_and_mandate(parsed)
            payload = unwrapped["payload"]
            mandate = unwrapped["mandate"]
            is_mcp = unwrapped["isMcpJsonRpc"]
            rpc_id = unwrapped.get("rpcId")
            header_version = h.headers.get("X-CXP-Version")
            if header_version is not None and header_version != CXP_VERSION:
                h.send_json(
                    403,
                    _mcp_deny_body(is_mcp, rpc_id, "profile_version_unsupported"),
                    headers={
                        "X-CXP-Decision": "DENY",
                        "X-CXP-Reason": "profile_version_unsupported",
                    },
                )
                return
            result: dict[str, Any]
            if mandate is None:
                if mode == "audit":
                    result = evaluate_audit_unsigned_call(
                        payload,
                        gate_key,
                        tool_policies=tool_policies,
                        require_tool_policy_contract=bool(require_contract),
                    )
                    _record_result(blast_radius, result, signed=False)
                    _notify_receipt(on_receipt, result)
                else:
                    deny_reason = "lockdown_mode" if mode == "lockdown" else "missing_cxp_mandate"
                    body_obj = _mcp_deny_body(is_mcp, rpc_id, deny_reason)
                    if not is_mcp:
                        body_obj["error"] = deny_reason
                        body_obj["message"] = (
                            "Execution blocked fail-closed: supply { payload, cxp_mandate } "
                            "or MCP params._meta.cxp_mandate"
                        )
                    h.send_json(
                        403,
                        body_obj,
                        headers={"X-CXP-Decision": "DENY", "X-CXP-Reason": deny_reason},
                    )
                    return
            else:
                directory = await _resolve_directory_async(get_directory)
                result = await evaluate_gate_async(
                    payload=payload,
                    mandate=mandate,
                    directory=directory,
                    gate_private_key=gate_key,
                    mode=mode,
                    velocity_tracker=velocity_tracker,
                    nonce_store=nonce_store,
                    tool_policies=tool_policies,
                    require_tool_policy_contract=bool(require_contract),
                    break_glass_human_kids=break_kids,
                )
                _record_result(blast_radius, result, signed=True)
                _notify_receipt(on_receipt, result)
                if not result["allowed"] and result["decision"] == "DENY":
                    body_obj = _mcp_deny_body(
                        is_mcp,
                        rpc_id,
                        result["reason"],
                        receipt_sha256=result["receiptSha256"],
                        receipt=result["receipt"],
                    )
                    h.send_json(
                        403,
                        body_obj,
                        headers={
                            "X-CXP-Decision": "DENY",
                            "X-CXP-Reason": result["reason"],
                            "X-CXP-Receipt-SHA256": result["receiptSha256"],
                        },
                    )
                    return
            forward_headers = {
                "Content-Type": "application/json",
                **accept_hdr,
                **session_hdr,
                "X-CXP-Decision": result["decision"],
                "X-CXP-Receipt-SHA256": result["receiptSha256"],
                "X-CXP-Principal": mandate["body"]["executor_kid"] if mandate else "unsigned_caller",
            }
            if result["decision"] == "AUDIT_ONLY":
                forward_headers["X-CXP-Audit-Would-Block"] = result["reason"]
            if result.get("gracePeriodUsed"):
                forward_headers["X-CXP-Key-Status"] = "grace-period"
            status, up_hdrs, body = _http_forward(
                "POST", f"{upstream_base}{req_url}", forward_headers, _json_bytes(payload)
            )
            out = {
                "Content-Type": _upstream_content_type(up_hdrs),
                "X-CXP-Decision": result["decision"],
                "X-CXP-Receipt-SHA256": result["receiptSha256"],
            }
            if result["decision"] == "AUDIT_ONLY":
                out["X-CXP-Audit-Would-Block"] = result["reason"]
            if result.get("gracePeriodUsed"):
                out["X-CXP-Key-Status"] = "grace-period"
            upstream_sid = up_hdrs.get("mcp-session-id")
            if upstream_sid:
                out["Mcp-Session-Id"] = upstream_sid
            h.send_bytes(status, body, out)
        except Exception:
            h.send_json(
                500,
                {"error": "gate_internal_error"},
            )

    handler_cls = _make_handler(lambda h: asyncio.run(handle(h)))
    host, port = _server_bind_options(options)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server


def create_signing_sidecar_server(options: Any) -> ThreadingHTTPServer:
    """Creates the outbound signing sidecar HTTP proxy server."""
    agent_key = _option(options, "agentPrivateKey", "agent_private_key")
    upstream_base = str(_option(options, "upstreamGateUrl", "upstream_gate_url")).rstrip("/")
    get_delegation_chain = _option(options, "getDelegationChain", "get_delegation_chain")
    ttl_seconds = _option(options, "ttlSeconds", "ttl_seconds")
    max_bytes = 1024 * 1024

    async def handle(h: BaseHTTPRequestHandler) -> None:
        try:
            req_url = h.path or "/"
            method = h.command
            try:
                _validate_request_target(req_url)
            except ValueError:
                h.send_json(400, {"error": "invalid_request_target"})
                return
            if req_url == "/healthz" and method == "GET":
                h.send_json(
                    200,
                    {
                        "status": "ok",
                        "component": "cxp-signing-sidecar",
                        "agent_kid": agent_key["kid"],
                        "alg": agent_key["alg"],
                        "v": CXP_VERSION,
                    },
                )
                return
            if method in ("GET", "DELETE"):
                fwd = _request_headers_for_upstream(h, include_last_event=False)
                status, up_hdrs, body = _http_forward(method, f"{upstream_base}{req_url}", fwd)
                out = {"Content-Type": _upstream_content_type(up_hdrs)}
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out)
                return
            if method != "POST":
                h.send_json(405, {"error": "method_not_allowed"})
                return
            try:
                raw = h.read_body(max_bytes)
            except _PayloadTooLarge:
                h.send_json(413, {"error": "payload_too_large"})
                return
            except ValueError:
                h.send_json(400, {"error": "invalid_json"})
                return
            try:
                parsed = parse_json_strict(raw)
            except Exception:
                h.send_json(400, {"error": "invalid_json"})
                return
            session_hdr = {}
            sid_in = h.headers.get("Mcp-Session-Id")
            if sid_in is not None:
                session_hdr["Mcp-Session-Id"] = sid_in
            accept_hdr = {}
            accept_in = h.headers.get("Accept")
            if accept_in is not None:
                accept_hdr["Accept"] = accept_in
            if is_mcp_passthrough_message(parsed):
                status, up_hdrs, body = _http_forward(
                    "POST",
                    f"{upstream_base}{req_url}",
                    {"Content-Type": "application/json", **accept_hdr, **session_hdr},
                    _json_bytes(parsed),
                )
                h.send_bytes(
                    status,
                    body,
                    {
                        "Content-Type": _upstream_content_type(up_hdrs),
                        "X-CXP-Sidecar": "passthrough",
                    },
                )
                return
            chain_val = (
                get_delegation_chain()
                if callable(get_delegation_chain)
                else get_delegation_chain
            )
            if inspect.isawaitable(chain_val):
                chain_val = await chain_val
            attach_opts: dict[str, Any] = {"delegationChain": chain_val}
            if ttl_seconds is not None:
                attach_opts["ttlSeconds"] = ttl_seconds
            attached = attach_mandate_to_payload(agent_key, parsed, attach_opts)
            signed_body = attached["signedBody"]
            compact_headers = attached["compactHeaders"]
            status, up_hdrs, body = _http_forward(
                "POST",
                f"{upstream_base}{req_url}",
                {
                    "Content-Type": "application/json",
                    **accept_hdr,
                    **session_hdr,
                    **compact_headers,
                },
                _json_bytes(signed_body),
            )
            out = {
                "Content-Type": _upstream_content_type(up_hdrs),
                "X-CXP-Sidecar-Signed-By": agent_key["kid"],
            }
            for in_name, out_name in (
                ("x-cxp-decision", "X-CXP-Decision"),
                ("x-cxp-reason", "X-CXP-Reason"),
                ("x-cxp-receipt-sha256", "X-CXP-Receipt-SHA256"),
            ):
                val = up_hdrs.get(in_name)
                if val:
                    out[out_name] = val
            sid = up_hdrs.get("mcp-session-id")
            if sid:
                out["Mcp-Session-Id"] = sid
            h.send_bytes(status, body, out)
        except Exception:
            h.send_json(
                500,
                {"error": "sidecar_internal_error"},
            )

    handler_cls = _make_handler(lambda h: asyncio.run(handle(h)))
    host, port = _server_bind_options(options)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server


def create_unified_gateway_server(options: Any) -> ThreadingHTTPServer:
    """Creates the single-process unified CXP gateway server."""
    auto_infer = _option(options, "autoInferSchemas", "auto_infer_schemas", default=True)
    if auto_infer is None:
        auto_infer = True
    mode = _option(options, "mode", default="enforce") or "enforce"
    velocity_tracker = _option(options, "velocityTracker", "velocity_tracker")
    if velocity_tracker is None:
        velocity_tracker = InMemoryVelocityTracker()
    nonce_store = _option(options, "nonceStore", "nonce_store")
    if nonce_store is None:
        nonce_store = InMemoryNonceStore()
    blast_radius = _option(options, "blastRadiusTracker", "blast_radius_tracker")
    if blast_radius is None:
        blast_radius = AuditBlastRadiusTracker()
    upstream_base = str(_option(options, "upstreamUrl", "upstream_url")).rstrip("/")
    default_scope = _option(options, "defaultScope", "default_scope")
    tool_policies = _option(options, "toolPolicies", "tool_policies")
    get_directory = _option(options, "getDirectory", "get_directory")
    on_receipt = _option(options, "onReceipt", "on_receipt")
    max_bytes = 1024 * 1024

    now_iso = now_utc_iso()
    now_dt = datetime.now(timezone.utc)
    not_before = (now_dt - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    not_after = (now_dt + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gateway_authority = generate_key_pair(
        {"alg": "ecdsa-p256", "kid": "cxp_gateway_authority_ephemeral", "createdAt": now_iso}
    )
    gateway_workload = generate_key_pair(
        {"alg": "hybrid-ecdsa-p256-mldsa65", "kid": "cxp_gateway_workload_ephemeral", "createdAt": now_iso}
    )
    gateway_gate = generate_key_pair(
        {"alg": "hybrid-ecdsa-p256-mldsa65", "kid": "cxp_gateway_verifier_ephemeral", "createdAt": now_iso}
    )
    local_root_grant = create_delegation_grant(
        gateway_authority["privateKey"],
        {
            "subjectKid": gateway_workload["publicKey"]["kid"],
            "scope": default_scope,
            "notBefore": not_before,
            "expiresAt": not_after,
        },
    )
    local_keys = [
        public_key_to_principal_entry(
            gateway_authority["publicKey"],
            "human",
            {"notBefore": not_before, "notAfter": not_after},
        ),
        public_key_to_principal_entry(
            gateway_workload["publicKey"],
            "ai-agent",
            {"notBefore": not_before, "notAfter": not_after},
        ),
    ]

    async def resolve_directory() -> dict[str, Any]:
        if not get_directory:
            return {
                "v": CXP_VERSION,
                "issuer": "cxp-unified-gateway",
                "updated_at": now_utc_iso(),
                "keys": local_keys,
                "circuit_breakers": [],
            }
        remote = await _resolve_directory_async(get_directory)
        existing_kids = {k.get("kid") for k in remote.get("keys", [])}
        merged_keys = list(remote.get("keys", [])) + [
            k for k in local_keys if k.get("kid") not in existing_kids
        ]
        out = dict(remote)
        out["keys"] = merged_keys
        return out

    async def handle(h: BaseHTTPRequestHandler) -> None:
        try:
            req_url = h.path or "/"
            method = h.command
            try:
                _validate_request_target(req_url)
            except ValueError:
                h.send_json(400, {"error": "invalid_request_target"})
                return
            if req_url == "/healthz" and method == "GET":
                h.send_json(
                    200,
                    {
                        "status": "ok",
                        "component": "cxp-unified-gateway",
                        "mode": mode,
                        "auto_infer_schemas": bool(auto_infer),
                        "inferred_tools": blast_radius.get_inferred_policies_snapshot()["totalTools"],
                        "v": CXP_VERSION,
                    },
                )
                return
            if req_url == "/_cxp/blast-radius" and method == "GET":
                h.send_json(200, blast_radius.report(mode), pretty=True)
                return
            if req_url == "/_cxp/inferred-policies" and method == "GET":
                h.send_json(200, blast_radius.get_inferred_policies_snapshot(), pretty=True)
                return
            if method in ("GET", "DELETE"):
                if mode == "lockdown":
                    h.send_json(
                        403,
                        {"error": "lockdown_mode", "decision": "DENY", "reason": "lockdown_mode"},
                        headers={"X-CXP-Decision": "DENY", "X-CXP-Reason": "lockdown_mode"},
                    )
                    return
                fwd = _request_headers_for_upstream(h, include_last_event=False)
                status, up_hdrs, body = _http_forward(method, f"{upstream_base}{req_url}", fwd)
                out = {"Content-Type": _upstream_content_type(up_hdrs)}
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out)
                return
            if method != "POST":
                h.send_json(405, {"error": "method_not_allowed"})
                return
            try:
                raw = h.read_body(max_bytes)
            except _PayloadTooLarge:
                h.send_json(413, {"error": "payload_too_large"})
                return
            except ValueError:
                h.send_json(400, {"error": "invalid_json"})
                return
            try:
                parsed = parse_json_strict(raw)
            except Exception:
                h.send_json(400, {"error": "invalid_json"})
                return
            session_hdr = {}
            sid_in = h.headers.get("Mcp-Session-Id")
            if sid_in is not None:
                session_hdr["Mcp-Session-Id"] = sid_in
            accept_hdr = {}
            accept_in = h.headers.get("Accept")
            if accept_in is not None:
                accept_hdr["Accept"] = accept_in
            if is_mcp_passthrough_message(parsed):
                status, up_hdrs, body = _http_forward(
                    "POST",
                    f"{upstream_base}{req_url}",
                    {"Content-Type": "application/json", **accept_hdr, **session_hdr},
                    _json_bytes(parsed),
                )
                if auto_infer and isinstance(parsed, dict) and parsed.get("method") == "tools/list" and 200 <= status < 300:
                    try:
                        list_resp = parse_json_strict(body)
                        tools = (list_resp.get("result") or {}).get("tools")
                        if isinstance(tools, list):
                            blast_radius.ingest_tool_schemas(tools)
                    except Exception:
                        pass
                h.send_bytes(
                    status,
                    body,
                    {
                        "Content-Type": _upstream_content_type(up_hdrs),
                        "X-CXP-Decision": "PASSTHROUGH",
                    },
                )
                return
            unwrapped = unwrap_payload_and_mandate(parsed)
            payload = unwrapped["payload"]
            incoming_mandate = unwrapped["mandate"]
            is_mcp = unwrapped["isMcpJsonRpc"]
            rpc_id = unwrapped.get("rpcId")
            header_version = h.headers.get("X-CXP-Version")
            if header_version is not None and header_version != CXP_VERSION:
                h.send_json(
                    403,
                    _mcp_deny_body(is_mcp, rpc_id, "profile_version_unsupported"),
                    headers={
                        "X-CXP-Decision": "DENY",
                        "X-CXP-Reason": "profile_version_unsupported",
                    },
                )
                return
            if incoming_mandate is not None:
                effective_mandate = incoming_mandate
            else:
                effective_mandate = create_execution_mandate(
                    gateway_workload["privateKey"],
                    payload,
                    {"delegationChain": [local_root_grant], "ttlSeconds": 60},
                )
            merged_policies: dict[str, ToolPolicyContract] = {}
            if auto_infer:
                merged_policies.update(blast_radius.get_inferred_policies_map())
            if tool_policies:
                merged_policies.update(tool_policies)
            directory = await resolve_directory()
            result = await evaluate_gate_async(
                payload=payload,
                mandate=effective_mandate,
                directory=directory,
                gate_private_key=gateway_gate["privateKey"],
                mode=mode,
                velocity_tracker=velocity_tracker,
                nonce_store=nonce_store,
                tool_policies=merged_policies if merged_policies else None,
                require_tool_policy_contract=bool(
                    _option(options, "requireToolPolicyContract", "require_tool_policy_contract")
                ),
                break_glass_human_kids=_option(
                    options, "breakGlassHumanKids", "break_glass_human_kids"
                ),
            )
            _record_result(blast_radius, result, signed=True)
            _notify_receipt(on_receipt, result)
            if not result["allowed"] and result["decision"] == "DENY":
                body_obj = _mcp_deny_body(
                    is_mcp,
                    rpc_id,
                    result["reason"],
                    message_prefix="CXP Gateway DENY",
                    receipt_sha256=result["receiptSha256"],
                    receipt=result["receipt"],
                )
                h.send_json(
                    403,
                    body_obj,
                    headers={
                        "X-CXP-Decision": "DENY",
                        "X-CXP-Reason": result["reason"],
                        "X-CXP-Receipt-SHA256": result["receiptSha256"],
                    },
                )
                return
            status, up_hdrs, body = _http_forward(
                "POST",
                f"{upstream_base}{req_url}",
                {
                    "Content-Type": "application/json",
                    **accept_hdr,
                    **session_hdr,
                    "X-CXP-Decision": result["decision"],
                    "X-CXP-Receipt-SHA256": result["receiptSha256"],
                    "X-CXP-Principal": (
                        effective_mandate.get("body", {}).get("executor_kid", "unknown")
                        if isinstance(effective_mandate, dict)
                        else "unknown"
                    ),
                },
                _json_bytes(payload),
            )
            out = {
                "Content-Type": _upstream_content_type(up_hdrs),
                "X-CXP-Decision": result["decision"],
                "X-CXP-Receipt-SHA256": result["receiptSha256"],
            }
            upstream_sid = up_hdrs.get("mcp-session-id")
            if upstream_sid:
                out["Mcp-Session-Id"] = upstream_sid
            h.send_bytes(status, body, out)
        except Exception:
            h.send_json(500, {"error": "gateway_internal_error"})

    handler_cls = _make_handler(lambda h: asyncio.run(handle(h)))
    host, port = _server_bind_options(options)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server


async def process_stdio_mcp_line_async(line: str, options: Any) -> dict[str, Any]:
    """Async parity for JS ``processStdioMcpLine`` accepting an options mapping."""
    trimmed = line.strip()
    if not trimmed:
        return {}
    mode = _option(options, "mode", default="audit") or "audit"
    gate_key = _option(options, "gatePrivateKey", "gate_private_key")
    tool_policies = _option(options, "toolPolicies", "tool_policies")
    require_contract = bool(
        _option(options, "requireToolPolicyContract", "require_tool_policy_contract", default=False)
    )
    blast_radius = _option(options, "blastRadiusTracker", "blast_radius_tracker")
    on_receipt = _option(options, "onReceipt", "on_receipt")
    break_kids = _option(options, "breakGlassHumanKids", "break_glass_human_kids")

    def reject_envelope(reason: str) -> dict[str, Any]:
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {reason}",
                        "data": {"decision": "DENY", "reason": reason},
                    },
                }
            )
        }

    try:
        parsed = parse_json_strict(trimmed)
    except Exception:
        if mode == "audit":
            return {"forwardLine": line}
        return reject_envelope("invalid_json")
    if parsed is None or not isinstance(parsed, (dict, list)):
        if mode == "audit":
            return {"forwardLine": json.dumps(parsed) if parsed is not None else line}
        return reject_envelope("invalid_json")
    if isinstance(parsed, list):
        if mode == "audit":
            return {"forwardLine": json.dumps(parsed)}
        return reject_envelope("jsonrpc_batch_not_supported")
    if not isinstance(parsed, dict):
        if mode == "audit":
            return {"forwardLine": line}
        return reject_envelope("invalid_json")
    if is_mcp_passthrough_message(parsed) or parsed.get("method") != "tools/call":
        if mode == "lockdown":
            return reject_envelope("lockdown_mode")
        return {"forwardLine": json.dumps(parsed)}
    unwrapped = unwrap_payload_and_mandate(parsed)
    payload = unwrapped["payload"]
    mandate = unwrapped["mandate"]
    rpc_id = unwrapped.get("rpcId")
    if mandate is None:
        if mode == "audit":
            res = evaluate_audit_unsigned_call(
                payload,
                gate_key,
                tool_policies=tool_policies,
                require_tool_policy_contract=require_contract,
            )
            if blast_radius is not None:
                _record_result(blast_radius, res, signed=False)
            _notify_receipt(on_receipt, res)
            return {"forwardLine": json.dumps(payload), "result": res}
        deny_reason = "lockdown_mode" if mode == "lockdown" else "missing_cxp_mandate"
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id if rpc_id is not None else None,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {deny_reason}",
                        "data": {"decision": "DENY", "reason": deny_reason},
                    },
                }
            )
        }
    get_directory = _option(options, "getDirectory", "get_directory")
    directory = await _resolve_directory_async(get_directory)
    velocity_tracker = _option(options, "velocityTracker", "velocity_tracker")
    nonce_store = _option(options, "nonceStore", "nonce_store")
    res = await evaluate_gate_async(
        payload=payload,
        mandate=mandate,
        directory=directory,
        gate_private_key=gate_key,
        mode=mode,
        velocity_tracker=velocity_tracker,
        nonce_store=nonce_store,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_contract,
        break_glass_human_kids=break_kids,
    )
    if blast_radius is not None:
        _record_result(blast_radius, res, signed=True)
    _notify_receipt(on_receipt, res)
    if not res["allowed"] and res["decision"] == "DENY":
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id if rpc_id is not None else None,
                    "error": {
                        "code": -32003,
                        "message": f"CXP Gate DENY: {res['reason']}",
                        "data": {
                            "decision": "DENY",
                            "reason": res["reason"],
                            "receipt_sha256": res["receiptSha256"],
                            "receipt": res["receipt"],
                        },
                    },
                }
            ),
            "result": res,
        }
    return {"forwardLine": json.dumps(payload), "result": res}


def create_stdio_mcp_gate_proxy(input_options: Any) -> dict[str, Any]:
    """Spawns an MCP stdio server and gates ndjson JSON-RPC 2.0 traffic between client and child."""
    command = _option(input_options, "command")
    args = list(_option(input_options, "args", default=[]) or [])
    gate_options = _option(input_options, "gateOptions", "gate_options") or {}
    if isinstance(gate_options, dict):
        gate_opts = dict(gate_options)
    else:
        gate_opts = {
            "getDirectory": _option(gate_options, "getDirectory", "get_directory"),
            "gatePrivateKey": _option(gate_options, "gatePrivateKey", "gate_private_key"),
            "mode": _option(gate_options, "mode", default="audit"),
            "velocityTracker": _option(gate_options, "velocityTracker", "velocity_tracker"),
            "nonceStore": _option(gate_options, "nonceStore", "nonce_store"),
            "toolPolicies": _option(gate_options, "toolPolicies", "tool_policies"),
            "requireToolPolicyContract": _option(
                gate_options, "requireToolPolicyContract", "require_tool_policy_contract"
            ),
            "breakGlassHumanKids": _option(gate_options, "breakGlassHumanKids", "break_glass_human_kids"),
            "blastRadiusTracker": _option(
                gate_options, "blastRadiusTracker", "blast_radius_tracker"
            ),
            "onReceipt": _option(gate_options, "onReceipt", "on_receipt"),
        }
    blast_radius = gate_opts.get("blastRadiusTracker") or gate_opts.get("blast_radius_tracker")
    if blast_radius is None:
        blast_radius = AuditBlastRadiusTracker()
    gate_opts["blastRadiusTracker"] = blast_radius
    if gate_opts.get("velocityTracker") is None and gate_opts.get("velocity_tracker") is None:
        gate_opts["velocityTracker"] = InMemoryVelocityTracker()
    if gate_opts.get("nonceStore") is None and gate_opts.get("nonce_store") is None:
        gate_opts["nonceStore"] = InMemoryNonceStore()
    client_in = _option(input_options, "clientIn", "client_in", default=sys.stdin)
    client_out = _option(input_options, "clientOut", "client_out", default=sys.stdout)
    log_out = _option(input_options, "logOut", "log_out", default=sys.stderr)
    cmd = list(command) if isinstance(command, (list, tuple)) else [str(command), *args]
    child = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    def _pump(stream: Any, sink: Any) -> None:
        if stream is None or sink is None:
            return
        try:
            for line in stream:
                try:
                    sink.write(line)
                    sink.flush()
                except Exception:
                    break
        finally:
            try:
                stream.close()
            except Exception:
                pass

    threading.Thread(target=_pump, args=(child.stdout, client_out), daemon=True).start()
    threading.Thread(target=_pump, args=(child.stderr, log_out), daemon=True).start()

    def _read_client() -> None:
        try:
            for line in client_in:
                try:
                    decision = asyncio.run(process_stdio_mcp_line_async(line, gate_opts))
                except Exception as exc:
                    try:
                        log_out.write(f"[cxp-gate stdio] error: {exc}\n")
                        log_out.flush()
                    except Exception:
                        pass
                    continue
                block = decision.get("blockResponseLine")
                forward = decision.get("forwardLine")
                try:
                    if block:
                        client_out.write(f"{block}\n")
                        client_out.flush()
                    elif forward and child.stdin is not None:
                        child.stdin.write(f"{forward}\n")
                        child.stdin.flush()
                except Exception:
                    break
        finally:
            try:
                if child.stdin is not None:
                    child.stdin.close()
            except Exception:
                pass

    threading.Thread(target=_read_client, daemon=True).start()
    return {"child": child, "blastRadius": blast_radius}
