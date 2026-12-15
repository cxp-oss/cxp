"""
Core CXP/1.0 Gate, Monotonic Delegation, Velocity Enforcement, Shadow Audit Blast-Radius,
and MCP `stdio` Gate Proxy for Python AI agent frameworks (LangGraph, FastMCP, CrewAI).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .canonicalize import canonicalize, canonicalize_to_bytes
from .crypto import (
    CXP_VERSION,
    algorithm_strength,
    is_hybrid_algorithm,
    now_utc_iso,
    principal_algorithm_violation,
    sha256_hex,
    sign_canonical_object,
    to_b64u,
    verify_canonical_object,
)
from .policy import ToolPolicyContract, evaluate_argument_predicate, extract_mutation_context, lookup_tool_policy_contract

CXP_DELEGATION_DOMAIN = "CXP-DELEGATION/1.0\n"
CXP_MANDATE_DOMAIN = "CXP-MANDATE/1.0\n"
CXP_RECEIPT_DOMAIN = "CXP-RECEIPT/1.0\n"
MAX_DELEGATION_DEPTH = 8

_STRICT_RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")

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

    def check_and_reserve(
        self,
        bucket_key: str,
        amount_usd: float,
        window_seconds: int,
        max_window_spend_usd: float,
        max_calls_per_window: int,
        now_ms: int,
    ) -> dict[str, Any]:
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

    def has_and_mark(self, key: str, expires_at_ms: int, now_ms: int) -> bool:
        if len(self._seen) > 50_000:
            self._seen = {k: exp for k, exp in self._seen.items() if exp > now_ms}
        existing_exp = self._seen.get(key)
        if existing_exp is not None and existing_exp > now_ms:
            return True
        self._seen[key] = expires_at_ms
        return False


class AuditBlastRadiusTracker:
    def __init__(self, max_events: int = 500) -> None:
        self._events: list[dict[str, Any]] = []
        self._max_events = max_events

    def record(self, event: dict[str, Any]) -> None:
        self._events.append(event)
        if len(self._events) > self._max_events:
            self._events.pop(0)

    def report(self, mode: str = "audit") -> dict[str, Any]:
        unsigned_calls = 0
        signed_calls = 0
        would_block_calls = 0
        uncontracted_calls = 0
        cumulative_exposure = 0.0
        max_single = 0.0
        tools: set[str] = set()
        findings: dict[str, int] = {}

        for ev in self._events:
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
            "totalToolCalls": len(self._events),
            "unsignedCalls": unsigned_calls,
            "signedCalls": signed_calls,
            "wouldBlockCalls": would_block_calls,
            "uncontractedCalls": uncontracted_calls,
            "cumulativeExposureUsd": cumulative_exposure,
            "maxSingleCallUsd": max_single,
            "distinctTools": sorted(tools),
            "findingsByReason": findings,
            "recentEvents": list(self._events),
        }


def public_key_to_principal_entry(
    public_key: dict[str, Any],
    principal_type: str,
    status: str = "active",
    not_before: str = "2026-01-01T00:00:00Z",
    not_after: str = "2028-01-01T00:00:00Z",
) -> dict[str, Any]:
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
    return {
        "kid": public_key["kid"],
        "principal_type": principal_type,
        "alg": public_key["alg"],
        "status": status,
        "not_before": not_before,
        "not_after": not_after,
        "public_keys": pub_keys,
    }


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
    if c_scope["window_seconds"] > p_scope["window_seconds"]:
        return False, "delegation_widening_violation: window_seconds exceeds parent"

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
    subject_kid: str,
    scope: dict[str, Any],
    grant_id: str | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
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


def create_execution_mandate(
    executor_private_key: dict[str, Any],
    payload: Any,
    delegation_chain: list[dict[str, Any]] | None = None,
    ttl_seconds: int = 120,
    ts: str | None = None,
    nonce: str | None = None,
    mandate_id: str | None = None,
) -> dict[str, Any]:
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


def _evaluate_principal_epoch(entry: dict[str, Any], now_ms: int) -> tuple[bool, str, bool]:
    nb = _parse_utc_ms(entry["not_before"])
    na = _parse_utc_ms(entry["not_after"])
    if nb is None or na is None:
        return False, "invalid_key_epoch_window", False
    if entry["status"] == "revoked":
        return False, "key_revoked", False
    if now_ms < nb:
        return False, "key_not_yet_valid", False
    if now_ms > na:
        return False, "key_expired", False
    if entry["status"] == "grace-period":
        return True, "accepted_grace_period", True
    return True, "accepted_active", False


def evaluate_gate(
    payload: Any,
    mandate: dict[str, Any],
    directory: dict[str, Any],
    gate_private_key: dict[str, Any],
    mode: str = "enforce",
    now: str | None = None,
    velocity_tracker: InMemoryVelocityTracker | None = None,
    nonce_store: InMemoryNonceStore | None = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    break_glass_human_kids: list[str] | None = None,
    break_glass_threshold: int = 1,
    require_human_quorum_by_default: bool = True,
) -> dict[str, Any]:
    now_str = now or now_utc_iso()
    now_ms = _parse_utc_ms(now_str) or int(time.time() * 1000)
    mutation = extract_mutation_context(
        payload,
        tool_policies=tool_policies,
        require_tool_policy_contract=require_tool_policy_contract,
    )
    mandate_sha256 = sha256_hex(canonicalize_to_bytes(mandate))
    key_map = {k["kid"]: k for k in directory.get("keys", [])}
    executor_kid = mandate["body"]["executor_kid"]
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

    # 1. Exact RFC 8785 payload hash match
    if not _const_eq(mandate["body"]["mutation_sha256"], mutation["mutationSha256"]):
        return emit(False, "payload_hash_mismatch")

    # 2. Mandate timestamps & TTL
    m_ts = _parse_utc_ms(mandate["body"]["ts"])
    m_exp = _parse_utc_ms(mandate["body"]["expires_at"])
    if m_ts is None or m_exp is None or m_exp < m_ts:
        return emit(False, "invalid_mandate_timestamps")
    if now_ms > m_exp:
        return emit(False, "mandate_expired")
    if m_ts > now_ms + 60_000:
        return emit(False, "mandate_future_timestamp")

    # 3. Replay check
    if nonce_store is not None:
        if nonce_store.has_and_mark(f"{executor_kid}:{mandate['body']['nonce']}", m_exp, now_ms):
            return emit(False, "mandate_replay_detected")

    # 4. Verify mandate signatures
    grace_used = False
    verified_signers: dict[str, dict[str, Any]] = {}
    for approval in mandate.get("approvals", []):
        entry = key_map.get(approval["kid"])
        if not entry:
            return emit(False, f"unknown_signer_kid:{approval['kid']}")
        if entry["alg"] != approval["alg"]:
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
            approval["sigs"],
            principal_entry_to_public_key(entry),
        )
        if not ver["valid"]:
            return emit(False, f"invalid_mandate_signature:{approval['kid']}")
        verified_signers[entry["kid"]] = entry

    if executor_kid not in verified_signers:
        return emit(False, "missing_executor_signature")

    human_approvers = [k["kid"] for k in verified_signers.values() if k["principal_type"] == "human"]
    bg_set = set(break_glass_human_kids or [])
    bg_satisfied = bool(bg_set) and len([k for k in human_approvers if k in bg_set]) >= break_glass_threshold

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
            issuer = key_map.get(grant["body"]["issuer_kid"])
            if not issuer:
                return emit(False, f"unknown_delegation_issuer:{grant['body']['issuer_kid']}")
            issuer_alg_violation = principal_algorithm_violation(issuer)
            if issuer_alg_violation is not None:
                return emit(False, issuer_alg_violation)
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
                if grant["body"]["parent_grant_sha256"] is not None:
                    return emit(False, "delegation_root_invalid_parent")
            else:
                parent = chain[i - 1]
                expected_hash = sha256_hex(canonicalize_to_bytes(parent))
                if not grant["body"]["parent_grant_sha256"] or not _const_eq(
                    grant["body"]["parent_grant_sha256"], expected_hash
                ):
                    return emit(False, "delegation_parent_hash_mismatch")
                if grant["body"]["issuer_kid"] != parent["body"]["subject_kid"]:
                    return emit(False, "delegation_subject_chain_broken")
                mono_ok, mono_err = check_monotonic_attenuation(parent["body"], grant["body"])
                if not mono_ok:
                    return emit(False, mono_err or "delegation_widening_violation")

            ok_ep, ep_reason, is_grace = _evaluate_principal_epoch(issuer, now_ms)
            if not ok_ep:
                return emit(False, f"delegation_issuer_{ep_reason}:{issuer['kid']}")
            if is_grace:
                grace_used = True

            g_nb = _parse_utc_ms(grant["body"]["not_before"])
            g_exp = _parse_utc_ms(grant["body"]["expires_at"])
            if g_nb is None or g_exp is None or now_ms < g_nb or now_ms > g_exp:
                return emit(False, "delegation_expired_or_not_yet_valid")

            ver = verify_canonical_object(
                CXP_DELEGATION_DOMAIN,
                grant["body"],
                grant["sigs"],
                principal_entry_to_public_key(issuer),
            )
            if not ver["valid"]:
                return emit(False, f"invalid_delegation_signature:{issuer['kid']}")

        leaf_grant = chain[-1]
        if leaf_grant["body"]["subject_kid"] != executor_kid:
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
            vel = velocity_tracker.check_and_reserve(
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


def process_stdio_mcp_line(
    line: str,
    get_directory: Callable[[], dict[str, Any]],
    gate_private_key: dict[str, Any],
    mode: str = "audit",
    velocity_tracker: InMemoryVelocityTracker | None = None,
    nonce_store: InMemoryNonceStore | None = None,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
    blast_radius: AuditBlastRadiusTracker | None = None,
) -> dict[str, Any]:
    trimmed = line.strip()
    if not trimmed:
        return {}
    try:
        parsed = json.loads(trimmed)
    except json.JSONDecodeError:
        return {"forwardLine": line}

    if not isinstance(parsed, dict):
        return {"forwardLine": line}

    method = parsed.get("method")
    if parsed.get("jsonrpc") == "2.0" and isinstance(method, str):
        if method.startswith("notifications/") or method in MCP_NON_MUTATING_PASSTHROUGH_METHODS:
            return {"forwardLine": json.dumps(parsed)}

    if method != "tools/call":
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
            return {"forwardLine": json.dumps(payload), "result": res}
        return {
            "blockResponseLine": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32003,
                        "message": "CXP Gate DENY: missing_cxp_mandate",
                        "data": {"decision": "DENY", "reason": "missing_cxp_mandate"},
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
