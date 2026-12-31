"""CLI-side denial diagnostics: maps gate denial reasons to human hints.

Presentation only: this module is never imported by the gate itself.
"""

from __future__ import annotations

_EXACT_HINTS: dict[str, str] = {
    "amount_cap_exceeded": (
        "call exceeded max_amount_usd in the delegation scope; "
        "raise max_amount_usd or re-sign a narrower mandate"
    ),
    "env_not_allowed": (
        "env is outside allowed_envs; add the env to the delegation scope "
        "or call an allowed env"
    ),
    "tool_not_allowed": (
        "tool is outside allowed_tools; add the tool to the delegation scope "
        "or call an allowed tool"
    ),
    "velocity_call_cap_exceeded": (
        "call count exceeded max_calls_per_window; wait for window_seconds "
        "to reset or raise the cap"
    ),
    "velocity_spend_cap_exceeded": (
        "cumulative spend exceeded max_window_spend_usd; wait for "
        "window_seconds to reset or raise the cap"
    ),
    "mandate_expired": (
        "mandate TTL elapsed; re-sign with a fresh timestamp or longer ttl_seconds"
    ),
    "mandate_replay_detected": (
        "mandate nonce was already consumed; mint a fresh single-use mandate"
    ),
    "missing_cxp_mandate": (
        "request carried no mandate; attach params._meta.cxp_mandate with "
        "CxpMandateSigner or an adapter"
    ),
    "lockdown_mode": "gate is in lockdown; clear the circuit breaker or switch mode",
    "payload_hash_mismatch": (
        "mandate does not bind the supplied payload; sign the exact tools/call envelope"
    ),
    "invalid_mandate_timestamps": (
        "mandate timestamps are inconsistent; re-sign with a valid ts/expires_at pair"
    ),
    "malformed_mandate": "mandate JSON is malformed; re-mint with current SDK helpers",
    "delegation_widening_violation": (
        "child scope widens its parent; attenuate the child grant before signing"
    ),
    "downgrade_forbidden": (
        "delegation chain downgrades an algorithm; use hybrid keys on every machine hop"
    ),
    "delegation_root_must_be_human": (
        "delegation chain must root at a human approver grant"
    ),
    "missing_executor_signature": (
        "mandate lacks an executor signature; sign with the agent key"
    ),
    "invalid_mandate_signature": (
        "mandate signature verification failed; check keys, principals directory, "
        "and canonicalization"
    ),
}

_PREFIX_HINTS: tuple[tuple[str, str], ...] = (
    (
        "policy_predicate_failed:",
        "tool policy predicate rejected an argument; fix the argument or adjust toolPolicies",
    ),
    (
        "missing_required_arg:",
        "tool policy requires an argument that is missing; include it in the call",
    ),
    (
        "missing_required_env_arg:",
        "tool policy requires an env argument that is missing; include env in the call",
    ),
    (
        "missing_required_monetary_arg:",
        "monetary tool policy requires an amount argument that is missing",
    ),
    (
        "circuit_breaker_tripped:",
        "a circuit breaker is active; clear it once the incident is resolved",
    ),
    (
        "delegation_issuer_",
        "delegation issuer key is not active or not trusted at this time",
    ),
    (
        "unknown_delegation_issuer:",
        "delegation grant issuer kid is not in the directory",
    ),
    ("unknown_signer_kid:", "mandate signer kid is not in the principal directory"),
    ("invalid_mandate_signature:", "mandate signature verification failed"),
    ("key_", "delegation or signer key is revoked, expired, or not yet valid"),
    (
        "delegation_",
        "delegation chain validation failed; verify attenuation and directory state",
    ),
)


def denial_hint(reason: str | None) -> str | None:
    """Returns a one-line remediation hint for a gate denial reason, if known."""
    if not reason:
        return None
    exact = _EXACT_HINTS.get(reason)
    if exact is not None:
        return exact
    for prefix, hint in _PREFIX_HINTS:
        if reason.startswith(prefix):
            return hint
    return None


def reason_from_error(message: str) -> str | None:
    """Extracts a gate reason from a thrown denial error message, if present."""
    marker = "CXP Gate DENY:"
    index = message.find(marker)
    if index < 0:
        return None
    reason = message[index + len(marker) :].strip()
    sep = reason.find(" — ")
    if sep >= 0:
        reason = reason[:sep].strip()
    return reason or None
