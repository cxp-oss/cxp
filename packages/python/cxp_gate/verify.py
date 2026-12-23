"""
CXP/1.0 End-to-End Verifier SDK (Python port of @cxp-js/verify).

Unifies:
- CXP-001 algorithm-agile dual-signed webhook headers
- CXP-001 compact detached JSON receipt envelopes
- CXP-001 verifiable ledger signed tree heads, inclusion & consistency proofs
- CXP-001 /.well-known/cxp-keys.json discovery & key-epoch lifecycle enforcement
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .canonicalize import parse_json_strict
from .crypto import (
    CXP_VERSION,
    SUPPORTED_ALGS,
    _get_header_case_insensitive,
    parse_cxp_sig_header,
    verify_payload,
)
from .gate import verify_execution_receipt
from .merkle import (
    CXP_DEFAULT_WITNESS_QUORUM,
    co_sign_tree_head,
    compute_sth_signing_input,
    detect_sth_split_view,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_sth_with_witnesses,
    verify_tree_head,
)

__all__ = [
    "CXP_DEFAULT_WITNESS_QUORUM",
    "MAX_DISCOVERY_BYTES",
    "co_sign_tree_head",
    "compute_sth_signing_input",
    "detect_sth_split_view",
    "discovery_key_to_public_key",
    "evaluate_discovery_key_epoch",
    "fetch_discovery_document",
    "is_private_or_reserved_host",
    "validate_discovery_document",
    "verify_execution_receipt_with_discovery",
    "verify_ledger_with_discovery",
    "verify_sth_with_witnesses",
    "verify_webhook_with_discovery",
]

MAX_DISCOVERY_BYTES = 1024 * 1024  # 1 MB strict cap per CXP-001 DoS mitigation
_UNSET = object()


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_ms(ts: Any) -> int | None:
    if not isinstance(ts, str):
        return None
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z\Z", ts):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(dt.timestamp() * 1000)


_FORBIDDEN_DISCOVERY_FIELDS = frozenset(
    {
        "privatekey",
        "private_key",
        "secretkey",
        "secret_key",
        "pkcs8",
        "sk",
        "d",
        "seed",
        "xi",
    }
)


def _assert_no_private_material(val: Any) -> None:
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and k.lower() in _FORBIDDEN_DISCOVERY_FIELDS:
                raise ValueError(
                    "CXP-001 security violation: discovery document contains forbidden "
                    f'private key field "{k}"'
                )
            if isinstance(v, str) and "BEGIN PRIVATE KEY" in v:
                raise ValueError(
                    "CXP-001 security violation: discovery document contains PEM private key material"
                )
            _assert_no_private_material(v)
    elif isinstance(val, list):
        for item in val:
            _assert_no_private_material(item)


def validate_discovery_document(
    raw: Any, expected_issuer: str | None = None
) -> dict[str, Any]:
    """Validates the structural integrity of a CXP-001 Discovery Document."""
    if not isinstance(raw, dict):
        raise ValueError("CXP-001 discovery document must be a JSON object")
    _assert_no_private_material(raw)
    if raw.get("v") != CXP_VERSION:
        raise ValueError(f"Unsupported CXP-001 discovery version: {str(raw.get('v'))}")
    issuer = raw.get("issuer")
    if not isinstance(issuer, str) or len(issuer) == 0:
        raise ValueError("CXP-001 discovery document missing issuer")
    if expected_issuer is not None and issuer != expected_issuer:
        raise ValueError(
            f'CXP-001 issuer mismatch: expected "{expected_issuer}", got "{issuer}"'
        )
    keys = raw.get("keys")
    if not isinstance(keys, list):
        raise ValueError("CXP-001 discovery document missing keys array")
    valid_statuses = {"active", "grace-period", "revoked"}
    seen_kids: set[str] = set()
    for k in keys:
        if not isinstance(k, dict):
            raise ValueError("CXP-001 key entry must be an object")
        kid = k.get("kid")
        if not isinstance(kid, str) or len(kid) == 0:
            raise ValueError("CXP-001 key entry missing kid")
        status = k.get("status")
        if not isinstance(status, str) or status not in valid_statuses:
            raise ValueError(
                f'CXP-001 key "{kid}" has invalid status: {str(status)}'
            )
        if kid in seen_kids:
            raise ValueError(f"CXP-001 duplicate kid rejected: {kid}")
        seen_kids.add(kid)
    return raw


def _parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                val = int(part, 8)
            else:
                val = int(part, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)
    if len(nums) == 4:
        if any(n > 255 for n in nums):
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    elif len(nums) == 3:
        if nums[0] > 255 or nums[1] > 255 or nums[2] > 0xFFFF:
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    elif len(nums) == 2:
        if nums[0] > 255 or nums[1] > 0xFFFFFF:
            return None
        value = (nums[0] << 24) | nums[1]
    else:
        if nums[0] > 0xFFFFFFFF:
            return None
        value = nums[0]
    return ipaddress.IPv4Address(value)


def _is_reserved_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_reserved_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_reserved_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _is_reserved_ip(client) or _is_reserved_ip(server):
                return True
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_reserved_ip(embedded):
                return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    return False


def is_private_or_reserved_host(hostname: str) -> bool:
    """Rejects loopback, private, reserved, link-local/metadata, CGNAT and multicast host literals."""
    if not isinstance(hostname, str):
        return True
    h = hostname.strip().strip("[]").rstrip(".").lower()
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost"):
        return True
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = _parse_legacy_ipv4(h)
    if ip is None:
        return False
    return _is_reserved_ip(ip)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Cross-origin redirects are refused by CXP-001",
            headers,
            fp,
        )


def fetch_discovery_document(
    url_str: str,
    *,
    expected_issuer: str | None = None,
    allow_http_localhost: bool = False,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Fetches and validates a CXP-001 discovery document with HTTPS, SSRF and 1 MB guards."""
    parts = urlsplit(url_str)
    if not parts.scheme or not parts.hostname:
        raise ValueError(f"Invalid CXP-001 discovery URL: {url_str}")
    hostname = parts.hostname
    is_localhost = hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme != "https":
        if not (
            allow_http_localhost and parts.scheme == "http" and is_localhost
        ):
            raise ValueError(
                f"CXP-001 requires HTTPS for key discovery (refused {parts.scheme}//{parts.netloc})"
            )
    if is_private_or_reserved_host(hostname):
        if not (allow_http_localhost and is_localhost):
            raise ValueError(
                f"CXP-001 SSRF protection blocked private or reserved discovery host: {hostname}"
            )
    else:
        try:
            infos = socket.getaddrinfo(
                hostname, parts.port or (443 if parts.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
            for info in infos:
                address = info[4][0]
                if is_private_or_reserved_host(str(address)):
                    raise ValueError(
                        f'CXP-001 SSRF protection blocked hostname "{hostname}" '
                        f"resolving to private IP {address}"
                    )
        except ValueError:
            raise
        except OSError as exc:
            raise ValueError(
                f'CXP-001 SSRF protection failed to resolve discovery host "{hostname}"'
            ) from exc
        if not infos:
            raise ValueError(
                f'CXP-001 SSRF protection resolved no addresses for host "{hostname}"'
            )

    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(
        url_str,
        method="GET",
        headers={
            "Accept": "application/cxp-principals+json, application/cxp-keys+json, application/json"
        },
    )
    try:
        with opener.open(req, timeout=timeout_ms / 1000.0) as resp:
            status = getattr(resp, "status", 200)
            if status < 200 or status >= 300:
                raise ValueError(
                    f"Failed to fetch CXP-001 discovery document: HTTP {status}"
                )
            content_len_raw = resp.headers.get("Content-Length")
            try:
                content_len = int(content_len_raw) if content_len_raw else 0
            except ValueError:
                content_len = 0
            if content_len > MAX_DISCOVERY_BYTES:
                raise ValueError(
                    f"CXP-001 discovery document exceeds {MAX_DISCOVERY_BYTES} byte limit"
                )
            buf = resp.read(MAX_DISCOVERY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(
            f"Failed to fetch CXP-001 discovery document: HTTP {exc.code}"
        ) from exc
    if len(buf) > MAX_DISCOVERY_BYTES:
        raise ValueError(
            f"CXP-001 discovery document exceeds {MAX_DISCOVERY_BYTES} byte limit"
        )
    try:
        text = buf.decode("utf-8", errors="strict")
        parsed = parse_json_strict(text)
    except Exception as exc:
        raise ValueError(f"Invalid CXP-001 discovery document JSON: {exc}") from exc
    return validate_discovery_document(parsed, expected_issuer)


def evaluate_discovery_key_epoch(
    entry: dict[str, Any],
    *,
    signature_ts: str,
    now: str | None = None,
    mode: str = "live",
) -> dict[str, Any]:
    """Evaluates CXP-001 Section 5.2 normative key-epoch lifecycle rules."""
    ts_ms = _parse_iso_ms(signature_ts)
    now_ms = _parse_iso_ms(now or _now_iso())
    nbf_ms = _parse_iso_ms(entry.get("not_before"))
    exp_ms = _parse_iso_ms(entry.get("not_after"))
    if ts_ms is None or now_ms is None or nbf_ms is None or exp_ms is None:
        return {
            "accepted": False,
            "reason": "invalid_epoch_timestamp",
            "gracePeriod": False,
        }
    status = entry.get("status")
    if status not in ("active", "grace-period", "revoked"):
        return {
            "accepted": False,
            "reason": "unknown_key_status",
            "gracePeriod": False,
        }
    if status == "revoked":
        if mode == "live":
            return {"accepted": False, "reason": "key_revoked", "gracePeriod": False}
        if entry.get("revocation_reason") == "key_compromise":
            return {
                "accepted": False,
                "reason": "key_compromised",
                "gracePeriod": False,
            }
        revoked_at = entry.get("revoked_at")
        if not revoked_at:
            return {"accepted": False, "reason": "key_revoked", "gracePeriod": False}
        rev_ms = _parse_iso_ms(revoked_at)
        if (
            rev_ms is not None
            and ts_ms >= nbf_ms
            and ts_ms < rev_ms
            and ts_ms <= exp_ms
        ):
            return {
                "accepted": True,
                "reason": "historical_before_revocation",
                "gracePeriod": False,
            }
        return {"accepted": False, "reason": "key_revoked", "gracePeriod": False}
    if ts_ms < nbf_ms or ts_ms > exp_ms:
        return {
            "accepted": False,
            "reason": "key_outside_epoch",
            "gracePeriod": False,
        }
    if mode == "live" and now_ms < nbf_ms:
        return {
            "accepted": False,
            "reason": "key_not_yet_valid",
            "gracePeriod": False,
        }
    if status == "grace-period":
        if mode == "live" and now_ms > exp_ms:
            return {
                "accepted": False,
                "reason": "grace_period_expired",
                "gracePeriod": True,
            }
        return {
            "accepted": True,
            "reason": "grace_period_valid",
            "gracePeriod": True,
        }
    if mode == "live" and now_ms > exp_ms:
        return {
            "accepted": False,
            "reason": "key_outside_epoch",
            "gracePeriod": False,
        }
    return {"accepted": True, "reason": "active_valid", "gracePeriod": False}


def discovery_key_to_public_key(entry: dict[str, Any]) -> dict[str, Any]:
    """Converts a CXP-001 Discovery Key Entry into a CxpPublicKey dict."""
    pk = entry.get("public_keys") if isinstance(entry.get("public_keys"), dict) else {}

    def _key(name: str) -> str | None:
        item = pk.get(name)
        return item.get("key") if isinstance(item, dict) else None

    out: dict[str, Any] = {
        "v": CXP_VERSION,
        "kid": entry.get("kid"),
        "alg": entry.get("alg"),
        "createdAt": entry.get("not_before"),
    }
    mapping = (
        ("ecdsaP256", "ecdsa-p256"),
        ("ed25519", "ed25519"),
        ("ecdsaP384", "ecdsa-p384"),
        ("mlDsa65", "ml-dsa-65"),
        ("mlDsa87", "ml-dsa-87"),
    )
    for dest, src in mapping:
        val = _key(src)
        if val is not None:
            out[dest] = val
    return out


def resolve_discovery_document(input_obj: dict[str, Any]) -> dict[str, Any]:
    doc = input_obj.get("discoveryDocument")
    if doc is not None:
        return validate_discovery_document(doc, input_obj.get("expectedIssuer"))
    url = input_obj.get("discoveryUrl")
    if url is not None:
        return fetch_discovery_document(
            url,
            expected_issuer=input_obj.get("expectedIssuer"),
            allow_http_localhost=bool(input_obj.get("allowHttpLocalhost", False)),
        )
    raise ValueError("Either discoveryDocument or discoveryUrl must be supplied")


def verify_webhook_with_discovery(
    payload: Any,
    *,
    headers: dict[str, str] | None = None,
    receipt: dict[str, Any] | None = None,
    discovery_document: dict[str, Any] | None = None,
    discovery_url: str | None = None,
    expected_issuer: str | None = None,
    allow_http_localhost: bool = False,
    mode: str = "live",
    now: str | None = None,
    max_clock_skew_seconds: float | None = None,
    is_replay_nonce: Any = None,
) -> dict[str, Any]:
    """End-to-end verification of an inline webhook or detached receipt against discovery."""
    input_obj = {
        "discoveryDocument": discovery_document,
        "discoveryUrl": discovery_url,
        "expectedIssuer": expected_issuer,
        "allowHttpLocalhost": allow_http_localhost,
    }
    try:
        doc = resolve_discovery_document(input_obj)
    except Exception as exc:
        return {
            "valid": False,
            "checks": {
                "discoveryValid": False,
                "epochValid": False,
                "payloadHashValid": False,
            },
            "error": str(exc),
        }

    kid: str | None = None
    signature_ts: str | None = None
    if receipt is not None:
        kid = receipt.get("kid")
        signature_ts = receipt.get("ts")
    elif headers is not None:
        kid = _get_header_case_insensitive(headers, "X-CXP-Key-Id")
        sig_hdr = _get_header_case_insensitive(headers, "X-CXP-Sig")
        if sig_hdr:
            try:
                signature_ts = parse_cxp_sig_header(sig_hdr).get("ts")
            except Exception:
                signature_ts = None

    if not kid or not signature_ts:
        return {
            "valid": False,
            "issuer": doc.get("issuer"),
            "checks": {
                "discoveryValid": True,
                "epochValid": False,
                "payloadHashValid": False,
            },
            "error": "Unable to extract kid and timestamp from CXP headers or receipt",
        }

    key_entry = next(
        (k for k in doc["keys"] if k.get("kid") == kid), None
    )
    if key_entry is None:
        return {
            "valid": False,
            "kid": kid,
            "issuer": doc.get("issuer"),
            "checks": {
                "discoveryValid": True,
                "epochValid": False,
                "payloadHashValid": False,
            },
            "error": (
                f'Key ID "{kid}" not found in CXP-001 discovery document for '
                f"{doc.get('issuer')}"
            ),
        }

    now_str = now or _now_iso()
    epoch = evaluate_discovery_key_epoch(
        key_entry, signature_ts=signature_ts, now=now_str, mode=mode
    )
    if not epoch["accepted"]:
        return {
            "valid": False,
            "kid": key_entry.get("kid"),
            "alg": key_entry.get("alg"),
            "issuer": doc.get("issuer"),
            "keyStatus": key_entry.get("status"),
            "gracePeriod": epoch["gracePeriod"],
            "epochReason": epoch["reason"],
            "checks": {
                "discoveryValid": True,
                "epochValid": False,
                "payloadHashValid": False,
            },
            "error": f'CXP-001 key-epoch rejected "{kid}": {epoch["reason"]}',
        }

    public_key = discovery_key_to_public_key(key_entry)
    now_ms = _parse_iso_ms(now_str)
    verify_input: dict[str, Any] = {}
    if headers is not None:
        verify_input["headers"] = headers
    if receipt is not None:
        verify_input["receipt"] = receipt
    verify_res = verify_payload(
        payload,
        verify_input,
        public_key,
        max_clock_skew_seconds=max_clock_skew_seconds,
        now_ms=now_ms,
        is_replay_nonce=is_replay_nonce,
    )

    vchecks = verify_res.get("checks", {})
    checks: dict[str, Any] = {
        "discoveryValid": True,
        "epochValid": True,
        "payloadHashValid": vchecks.get("payloadHashValid", False),
    }
    if "receiptHashValid" in vchecks:
        checks["receiptHashValid"] = vchecks["receiptHashValid"]
    if "ecdsaP256Valid" in vchecks:
        checks["ecdsaP256Valid"] = vchecks["ecdsaP256Valid"]
    if "ed25519Valid" in vchecks:
        checks["ed25519Valid"] = vchecks["ed25519Valid"]
    if "mlDsa65Valid" in vchecks:
        checks["mlDsa65Valid"] = vchecks["mlDsa65Valid"]

    out: dict[str, Any] = {
        "valid": bool(verify_res.get("valid")),
        "kid": key_entry.get("kid"),
        "alg": key_entry.get("alg"),
        "issuer": doc.get("issuer"),
        "keyStatus": key_entry.get("status"),
        "gracePeriod": epoch["gracePeriod"],
        "epochReason": epoch["reason"],
        "checks": checks,
    }
    if verify_res.get("mode") is not None:
        out["deliveryMode"] = verify_res["mode"]
    if verify_res.get("error") is not None:
        out["error"] = verify_res["error"]
    return out


def verify_ledger_with_discovery(
    sth: dict[str, Any],
    *,
    inclusion_proof: dict[str, Any] | None = None,
    leaf_entry: Any = _UNSET,
    consistency_proof: dict[str, Any] | None = None,
    previous_sth: dict[str, Any] | None = None,
    discovery_document: dict[str, Any] | None = None,
    discovery_url: str | None = None,
    expected_issuer: str | None = None,
    allow_http_localhost: bool = False,
    mode: str = "live",
    now: str | None = None,
) -> dict[str, Any]:
    """End-to-end verification of an STH, inclusion proof and consistency proof."""
    input_obj = {
        "discoveryDocument": discovery_document,
        "discoveryUrl": discovery_url,
        "expectedIssuer": expected_issuer,
        "allowHttpLocalhost": allow_http_localhost,
    }
    try:
        doc = resolve_discovery_document(input_obj)
    except Exception as exc:
        return {
            "valid": False,
            "checks": {
                "discoveryValid": False,
                "epochValid": False,
                "sthValid": False,
            },
            "error": str(exc),
        }

    key_entry = next(
        (k for k in doc["keys"] if k.get("kid") == sth.get("kid")), None
    )
    if key_entry is None:
        return {
            "valid": False,
            "kid": sth.get("kid"),
            "issuer": doc.get("issuer"),
            "checks": {
                "discoveryValid": True,
                "epochValid": False,
                "sthValid": False,
            },
            "error": (
                f'STH key ID "{sth.get("kid")}" not found in CXP-001 discovery document'
            ),
        }

    epoch = evaluate_discovery_key_epoch(
        key_entry, signature_ts=sth.get("ts"), now=now or _now_iso(), mode=mode
    )
    if not epoch["accepted"]:
        return {
            "valid": False,
            "kid": key_entry.get("kid"),
            "alg": key_entry.get("alg"),
            "issuer": doc.get("issuer"),
            "keyStatus": key_entry.get("status"),
            "gracePeriod": epoch["gracePeriod"],
            "checks": {
                "discoveryValid": True,
                "epochValid": False,
                "sthValid": False,
            },
            "error": (
                f'CXP-001 key-epoch rejected STH key "{key_entry.get("kid")}": '
                f'{epoch["reason"]}'
            ),
        }

    public_key = discovery_key_to_public_key(key_entry)
    sth_res = verify_tree_head(sth, public_key)
    if not sth_res.get("valid"):
        return {
            "valid": False,
            "kid": key_entry.get("kid"),
            "alg": key_entry.get("alg"),
            "issuer": doc.get("issuer"),
            "keyStatus": key_entry.get("status"),
            "gracePeriod": epoch["gracePeriod"],
            "checks": {
                "discoveryValid": True,
                "epochValid": True,
                "sthValid": False,
            },
            "error": sth_res.get("error") or "STH signature verification failed",
        }

    inclusion_valid: bool | None = None
    if inclusion_proof is not None:
        matches_tree = (
            inclusion_proof.get("ledger_id") == sth.get("ledger_id")
            and inclusion_proof.get("tree_size") == sth.get("tree_size")
        )
        kw: dict[str, Any] = {"expected_root_hash": sth.get("root_hash")}
        if leaf_entry is not _UNSET:
            kw["leaf_entry"] = leaf_entry
        inclusion_valid = matches_tree and verify_inclusion_proof(
            inclusion_proof, **kw
        )

    consistency_valid: bool | None = None
    if consistency_proof is not None:
        matches_second = (
            consistency_proof.get("ledger_id") == sth.get("ledger_id")
            and consistency_proof.get("second_size") == sth.get("tree_size")
        )
        matches_first = previous_sth is None or (
            consistency_proof.get("first_size") == previous_sth.get("tree_size")
            and consistency_proof.get("ledger_id") == previous_sth.get("ledger_id")
        )
        ckw: dict[str, Any] = {"expected_second_root": sth.get("root_hash")}
        if previous_sth is not None:
            ckw["expected_first_root"] = previous_sth.get("root_hash")
        consistency_valid = (
            matches_second
            and matches_first
            and verify_consistency_proof(consistency_proof, **ckw)
        )

    all_valid = (inclusion_valid is None or inclusion_valid) and (
        consistency_valid is None or consistency_valid
    )
    checks: dict[str, Any] = {
        "discoveryValid": True,
        "epochValid": True,
        "sthValid": True,
    }
    if inclusion_valid is not None:
        checks["inclusionValid"] = inclusion_valid
    if consistency_valid is not None:
        checks["consistencyValid"] = consistency_valid

    out: dict[str, Any] = {
        "valid": all_valid,
        "kid": key_entry.get("kid"),
        "alg": key_entry.get("alg"),
        "issuer": doc.get("issuer"),
        "keyStatus": key_entry.get("status"),
        "gracePeriod": epoch["gracePeriod"],
        "checks": checks,
    }
    if not all_valid:
        out["error"] = (
            "Merkle inclusion proof verification failed"
            if inclusion_valid is False
            else "Merkle consistency proof verification failed"
        )
    return out


def verify_execution_receipt_with_discovery(
    receipt: dict[str, Any],
    *,
    discovery_document: dict[str, Any] | None = None,
    discovery_url: str | None = None,
    expected_issuer: str | None = None,
    allow_http_localhost: bool = False,
    mode: str = "archival",
    now: str | None = None,
) -> dict[str, Any]:
    """Verifies a Gate Execution Receipt against a CXP-001 principals discovery document."""
    input_obj = {
        "discoveryDocument": discovery_document,
        "discoveryUrl": discovery_url,
        "expectedIssuer": expected_issuer,
        "allowHttpLocalhost": allow_http_localhost,
    }
    try:
        doc = resolve_discovery_document(input_obj)
    except Exception as exc:
        return {"valid": False, "error": str(exc)}

    body = receipt.get("body") if isinstance(receipt.get("body"), dict) else {}
    gate_kid = body.get("gate_kid")
    key_entry = next(
        (k for k in doc["keys"] if k.get("kid") == gate_kid), None
    )
    if key_entry is None:
        return {
            "valid": False,
            "gateKid": gate_kid,
            "error": f'Gate key "{gate_kid}" not found in principal directory',
        }

    epoch = evaluate_discovery_key_epoch(
        key_entry, signature_ts=body.get("ts"), now=now or _now_iso(), mode=mode
    )
    if not epoch["accepted"]:
        return {
            "valid": False,
            "gateKid": key_entry.get("kid"),
            "error": (
                f'Gate key epoch rejected "{key_entry.get("kid")}": {epoch["reason"]}'
            ),
        }

    ver = verify_execution_receipt(receipt, discovery_key_to_public_key(key_entry))
    out: dict[str, Any] = {
        "valid": bool(ver.get("valid")),
        "decision": body.get("decision"),
        "tool": body.get("tool"),
        "env": body.get("env"),
        "gateKid": key_entry.get("kid"),
    }
    if ver.get("receiptSha256") is not None:
        out["receiptSha256"] = ver["receiptSha256"]
    if ver.get("error") is not None:
        out["error"] = ver["error"]
    return out
