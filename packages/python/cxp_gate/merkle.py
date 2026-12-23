"""
CXP-001 Verifiable Ledger Merkle Proofs & Signed Tree Heads (Python port of @cxp-js/merkle).

Implements:
- RFC 6962 / RFC 9162 domain-separated SHA-256 Merkle trees:
    Empty tree:   SHA-256("")
    Leaf hash:    SHA-256(0x00 || JCS_UTF8(entry))
    Node hash:    SHA-256(0x01 || left || right)
- Merkle Inclusion Proofs (`generate_inclusion_proof`, `verify_inclusion_proof`)
- Merkle Consistency Proofs (`generate_consistency_proof`, `verify_consistency_proof`)
- Hybrid CXP/1.0 Signed Tree Heads (`sign_tree_head`, `verify_tree_head`)
- Witness co-signatures, quorum verification, and split-view detection
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .canonicalize import canonicalize, canonicalize_to_bytes
from .crypto import (
    CXP_VERSION,
    ML_DSA_CONTEXT,
    _ML_DSA_65_PUBLIC_KEY_BYTES,
    _ML_DSA_65_SIGNATURE_BYTES,
    from_b64u,
    sign_canonical_object,
    to_b64u,
    verify_canonical_object,
)

CXP_STH_TYPE = "cxp.ledger.sth"
CXP_INCLUSION_PROOF_TYPE = "cxp.ledger.inclusion_proof"
CXP_CONSISTENCY_PROOF_TYPE = "cxp.ledger.consistency_proof"
CXP_STH_DOMAIN_PREFIX = "CXP-STH/1.0\n"

# SHA-256("") per RFC 6962 §2.1
EMPTY_MERKLE_ROOT_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_EMPTY_MERKLE_ROOT_BYTES = bytes.fromhex(EMPTY_MERKLE_ROOT_HEX)
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z\Z")
_ECDSA_P256_SIG_BYTES = 64
_ED25519_SIG_BYTES = 64
_MAX_SAFE_TREE_SIZE = 0x7FFFFFFF

_STH_SUPPORTED_ALGS = frozenset(
    {"ecdsa-p256", "ed25519", "hybrid-ecdsa-p256-mldsa65", "mldsa65"}
)
_WITNESS_HYBRID_ALGS = ("hybrid-ecdsa-p256-mldsa65", "hybrid-ecdsa-p384-mldsa87")
CXP_DEFAULT_WITNESS_QUORUM = 2

_UNSET = object()


def _sha256(parts: list[bytes]) -> bytes:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()


def _hash_node_bytes(left: bytes, right: bytes) -> bytes:
    return _sha256([_NODE_PREFIX, left, right])


def _parse_hex32(hex_str: Any) -> bytes | None:
    if not isinstance(hex_str, str) or not _HEX_64_RE.match(hex_str):
        return None
    return bytes.fromhex(hex_str)


def _from_b64u_strict(encoded: Any) -> bytes | None:
    if not isinstance(encoded, str) or not encoded or not _B64URL_RE.match(encoded):
        return None
    try:
        raw = from_b64u(encoded)
    except Exception:
        return None
    if to_b64u(raw) != encoded:
        return None
    return raw


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _alg_requires_ecdsa(alg: str) -> bool:
    return alg in ("hybrid-ecdsa-p256-mldsa65", "ecdsa-p256")


def _alg_requires_ed25519(alg: str) -> bool:
    return alg == "ed25519"


def _alg_requires_mldsa65(alg: str) -> bool:
    return alg in ("hybrid-ecdsa-p256-mldsa65", "mldsa65")


def _is_supported_alg(alg: Any) -> bool:
    return isinstance(alg, str) and alg in _STH_SUPPORTED_ALGS


def _parse_rfc3339_utc_ms(ts: Any) -> int | None:
    if not isinstance(ts, str) or not _RFC3339_UTC_RE.match(ts):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(dt.timestamp() * 1000)


# ---------------------------------------------------------------------------
# Core Merkle Tree Construction (RFC 6962 / RFC 9162)
# ---------------------------------------------------------------------------


def compute_leaf_hash(entry: Any) -> str:
    """leaf_hash = SHA-256(0x00 || JCS_UTF8(entry)), or 0x00 || entry for raw bytes."""
    if isinstance(entry, (bytes, bytearray)):
        data = bytes(entry)
    else:
        data = canonicalize_to_bytes(entry)
    return _sha256([_LEAF_PREFIX, data]).hex()


def compute_node_hash(left_hex: str, right_hex: str) -> str:
    left = _parse_hex32(left_hex)
    right = _parse_hex32(right_hex)
    if left is None or right is None:
        raise ValueError("Node hash inputs MUST be 64-character lowercase hex SHA-256 digests")
    return _hash_node_bytes(left, right).hex()


def _compute_mth_bytes(leaves: list[bytes], start: int, end: int) -> bytes:
    n = end - start
    if n == 0:
        return _EMPTY_MERKLE_ROOT_BYTES
    if n == 1:
        return leaves[start]
    k = _largest_power_of_two_less_than(n)
    left = _compute_mth_bytes(leaves, start, start + k)
    right = _compute_mth_bytes(leaves, start + k, end)
    return _hash_node_bytes(left, right)


def build_merkle_tree(
    entries: list[Any] | tuple[Any, ...], *, prehashed: bool = False
) -> dict[str, Any]:
    """Builds an RFC 6962/9162 Merkle tree. Returns {treeSize, rootHash, leafHashes}."""
    leaf_hashes: list[str] = []
    leaf_buffers: list[bytes] = []
    for i, entry in enumerate(entries):
        if prehashed:
            hex_str = str(entry)
            buf = _parse_hex32(hex_str)
            if buf is None:
                raise ValueError(f"Invalid prehashed leaf digest at index {i}: {hex_str}")
            leaf_hashes.append(hex_str)
            leaf_buffers.append(buf)
        else:
            hex_str = compute_leaf_hash(entry)
            leaf_hashes.append(hex_str)
            leaf_buffers.append(bytes.fromhex(hex_str))
    root_bytes = _compute_mth_bytes(leaf_buffers, 0, len(leaf_buffers))
    return {
        "treeSize": len(leaf_hashes),
        "rootHash": root_bytes.hex(),
        "leafHashes": leaf_hashes,
    }


# ---------------------------------------------------------------------------
# Merkle Inclusion Proofs
# ---------------------------------------------------------------------------


def _build_audit_path(
    leaf_index: int, leaves: list[bytes], start: int, end: int
) -> list[str]:
    n = end - start
    if n <= 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        sub = _build_audit_path(leaf_index, leaves, start, start + k)
        sub.append(_compute_mth_bytes(leaves, start + k, end).hex())
        return sub
    sub = _build_audit_path(leaf_index - k, leaves, start + k, end)
    sub.append(_compute_mth_bytes(leaves, start, start + k).hex())
    return sub


def generate_inclusion_proof(
    tree: dict[str, Any], leaf_index: int, ledger_id: str = "default"
) -> dict[str, Any]:
    tree_size = tree["treeSize"]
    if not _is_int(leaf_index) or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError(
            f"leafIndex ({leaf_index}) out of bounds for treeSize ({tree_size})"
        )
    leaf_buffers = [bytes.fromhex(h) for h in tree["leafHashes"]]
    audit_path = _build_audit_path(leaf_index, leaf_buffers, 0, len(leaf_buffers))
    return {
        "v": CXP_VERSION,
        "type": CXP_INCLUSION_PROOF_TYPE,
        "ledger_id": ledger_id,
        "tree_size": tree_size,
        "leaf_index": leaf_index,
        "leaf_hash": tree["leafHashes"][leaf_index],
        "root_hash": tree["rootHash"],
        "audit_path": audit_path,
    }


def verify_inclusion_proof(
    proof: dict[str, Any],
    *,
    expected_root_hash: str | None = None,
    leaf_entry: Any = _UNSET,
) -> bool:
    try:
        if (
            proof.get("v") != CXP_VERSION
            or proof.get("type") != CXP_INCLUSION_PROOF_TYPE
            or not _is_int(proof.get("tree_size"))
            or not _is_int(proof.get("leaf_index"))
            or proof["tree_size"] <= 0
            or proof["tree_size"] > _MAX_SAFE_TREE_SIZE
            or proof["leaf_index"] < 0
            or proof["leaf_index"] >= proof["tree_size"]
        ):
            return False

        leaf_buf = _parse_hex32(proof.get("leaf_hash"))
        root_buf = _parse_hex32(proof.get("root_hash"))
        if leaf_buf is None or root_buf is None:
            return False

        if leaf_entry is not _UNSET:
            try:
                computed_leaf = bytes.fromhex(compute_leaf_hash(leaf_entry))
            except Exception:
                return False
            if computed_leaf != leaf_buf:
                return False

        if expected_root_hash is not None:
            expected_root = _parse_hex32(expected_root_hash)
            if expected_root is None or expected_root != root_buf:
                return False

        fn = proof["leaf_index"]
        sn = proof["tree_size"] - 1
        r = leaf_buf
        audit_path = proof.get("audit_path")
        if not isinstance(audit_path, list):
            return False
        for item in audit_path:
            if sn == 0:
                return False
            p = _parse_hex32(item)
            if p is None:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = _hash_node_bytes(p, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = _hash_node_bytes(r, p)
            fn >>= 1
            sn >>= 1

        return sn == 0 and r == root_buf
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Merkle Consistency Proofs
# ---------------------------------------------------------------------------


def _build_subproof(
    m: int,
    leaves: list[bytes],
    start: int,
    end: int,
    complete_subtree: bool,
) -> list[str]:
    n = end - start
    if m == n:
        if complete_subtree:
            return []
        return [_compute_mth_bytes(leaves, start, end).hex()]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        sub = _build_subproof(m, leaves, start, start + k, complete_subtree)
        sub.append(_compute_mth_bytes(leaves, start + k, end).hex())
        return sub
    sub = _build_subproof(m - k, leaves, start + k, end, False)
    sub.append(_compute_mth_bytes(leaves, start, start + k).hex())
    return sub


def generate_consistency_proof(
    tree: dict[str, Any], first_size: int, ledger_id: str = "default"
) -> dict[str, Any]:
    tree_size = tree["treeSize"]
    if not _is_int(first_size) or first_size < 0 or first_size > tree_size:
        raise ValueError(f"firstSize ({first_size}) must be an integer in [0, {tree_size}]")
    leaf_buffers = [bytes.fromhex(h) for h in tree["leafHashes"]]
    first_root = _compute_mth_bytes(leaf_buffers, 0, first_size).hex()
    consistency_path = (
        []
        if first_size == 0 or first_size == tree_size
        else _build_subproof(first_size, leaf_buffers, 0, len(leaf_buffers), True)
    )
    return {
        "v": CXP_VERSION,
        "type": CXP_CONSISTENCY_PROOF_TYPE,
        "ledger_id": ledger_id,
        "first_size": first_size,
        "second_size": tree_size,
        "first_root": first_root,
        "second_root": tree["rootHash"],
        "consistency_path": consistency_path,
    }


def verify_consistency_proof(
    proof: dict[str, Any],
    *,
    expected_first_root: str | None = None,
    expected_second_root: str | None = None,
) -> bool:
    try:
        if (
            proof.get("v") != CXP_VERSION
            or proof.get("type") != CXP_CONSISTENCY_PROOF_TYPE
            or not _is_int(proof.get("first_size"))
            or not _is_int(proof.get("second_size"))
            or proof["first_size"] < 0
            or proof["second_size"] < proof["first_size"]
            or proof["second_size"] > _MAX_SAFE_TREE_SIZE
        ):
            return False

        first_root = _parse_hex32(proof.get("first_root"))
        second_root = _parse_hex32(proof.get("second_root"))
        if first_root is None or second_root is None:
            return False

        if expected_first_root is not None:
            exp1 = _parse_hex32(expected_first_root)
            if exp1 is None or exp1 != first_root:
                return False
        if expected_second_root is not None:
            exp2 = _parse_hex32(expected_second_root)
            if exp2 is None or exp2 != second_root:
                return False

        path = proof.get("consistency_path")
        if not isinstance(path, list):
            return False

        if proof["first_size"] == 0:
            return len(path) == 0 and first_root == _EMPTY_MERKLE_ROOT_BYTES

        if proof["first_size"] == proof["second_size"]:
            return len(path) == 0 and first_root == second_root

        if len(path) == 0:
            return False

        path_buffers: list[bytes] = []
        for item in path:
            buf = _parse_hex32(item)
            if buf is None:
                return False
            path_buffers.append(buf)

        fn = proof["first_size"] - 1
        sn = proof["second_size"] - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        if _is_power_of_two(proof["first_size"]):
            fr = first_root
            sr = first_root
            start_index = 0
        else:
            fr = path_buffers[0]
            sr = path_buffers[0]
            start_index = 1

        for i in range(start_index, len(path_buffers)):
            if sn == 0:
                return False
            c = path_buffers[i]
            if (fn & 1) == 1 or fn == sn:
                fr = _hash_node_bytes(c, fr)
                sr = _hash_node_bytes(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = _hash_node_bytes(sr, c)
            fn >>= 1
            sn >>= 1

        return sn == 0 and fr == first_root and sr == second_root
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Signed Tree Heads (STH) — Hybrid ECDSA-P256 + ML-DSA-65
# ---------------------------------------------------------------------------


def compute_sth_signing_input(body: dict[str, Any]) -> dict[str, Any]:
    canonical_body = canonicalize(body)
    signing_input = CXP_STH_DOMAIN_PREFIX.encode("utf-8") + canonical_body.encode("utf-8")
    return {"canonicalBody": canonical_body, "signingInput": signing_input}


def _sth_body_from(sth: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": sth.get("v"),
        "type": sth.get("type"),
        "ledger_id": sth.get("ledger_id"),
        "tree_size": sth.get("tree_size"),
        "root_hash": sth.get("root_hash"),
        "ts": sth.get("ts"),
        "kid": sth.get("kid"),
        "alg": sth.get("alg"),
    }


def sign_tree_head(
    private_key: dict[str, Any],
    *,
    ledger_id: str,
    tree_size: int,
    root_hash: str,
    timestamp: str | None = None,
    ml_dsa65_rnd: bytes | None = None,
) -> dict[str, Any]:
    if private_key.get("v") != CXP_VERSION:
        raise ValueError(
            f"Unsupported CXP private key version: {str(private_key.get('v'))}"
        )
    alg = private_key.get("alg")
    if not _is_supported_alg(alg):
        raise ValueError(f"Unsupported CXP algorithm: {str(alg)}")
    if not _is_int(tree_size) or tree_size < 0:
        raise ValueError(f"Invalid treeSize: {tree_size}")
    if _parse_hex32(root_hash) is None:
        raise ValueError(f"Invalid rootHash: {root_hash}")
    if not isinstance(ledger_id, str) or len(ledger_id.strip()) == 0:
        raise ValueError("ledgerId is required")

    if timestamp is None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        ts = timestamp

    body = {
        "v": CXP_VERSION,
        "type": CXP_STH_TYPE,
        "ledger_id": ledger_id,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "ts": ts,
        "kid": private_key["kid"],
        "alg": alg,
    }
    signed = sign_canonical_object(CXP_STH_DOMAIN_PREFIX, body, private_key)
    out = dict(body)
    out["sigs"] = signed["sigs"]
    return out


def _verify_p256_component(
    pub_b64: str | None, sig_b64: str | None, signing_input: bytes
) -> bool:
    if not pub_b64 or not sig_b64:
        return False
    pub_bytes = _from_b64u_strict(pub_b64)
    sig_bytes = _from_b64u_strict(sig_b64)
    if pub_bytes is None or sig_bytes is None or len(sig_bytes) != _ECDSA_P256_SIG_BYTES:
        return False
    try:
        pk = serialization.load_der_public_key(pub_bytes)
        if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP256R1):
            return False
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        pk.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, Exception):
        return False


def _verify_ed25519_component(
    pub_b64: str | None, sig_b64: str | None, signing_input: bytes
) -> bool:
    if not pub_b64 or not sig_b64:
        return False
    pub_bytes = _from_b64u_strict(pub_b64)
    sig_bytes = _from_b64u_strict(sig_b64)
    if pub_bytes is None or sig_bytes is None or len(sig_bytes) != _ED25519_SIG_BYTES:
        return False
    try:
        pk = serialization.load_der_public_key(pub_bytes)
        if not isinstance(pk, ed25519.Ed25519PublicKey):
            return False
        pk.verify(sig_bytes, signing_input)
        return True
    except Exception:
        return False


def _verify_mldsa65_component(
    pub_b64: str | None, sig_b64: str | None, signing_input: bytes
) -> bool:
    if not pub_b64 or not sig_b64:
        return False
    pub_bytes = _from_b64u_strict(pub_b64)
    sig_bytes = _from_b64u_strict(sig_b64)
    if (
        pub_bytes is None
        or sig_bytes is None
        or len(pub_bytes) != _ML_DSA_65_PUBLIC_KEY_BYTES
        or len(sig_bytes) != _ML_DSA_65_SIGNATURE_BYTES
    ):
        return False
    try:
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(pub_bytes)
        pk.verify(sig_bytes, signing_input, ML_DSA_CONTEXT)
        return True
    except Exception:
        return False


def verify_tree_head(sth: dict[str, Any], public_key: dict[str, Any]) -> dict[str, Any]:
    def fail(error: str, checks: dict[str, Any] | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {"valid": False, "checks": checks or {}, "error": error}
        return out

    if sth.get("v") != CXP_VERSION or sth.get("type") != CXP_STH_TYPE:
        return fail("Invalid STH version or type")
    alg = public_key.get("alg")
    if public_key.get("v") != CXP_VERSION or not _is_supported_alg(alg):
        return fail("Invalid or unsupported public key")
    if sth.get("alg") != alg:
        return fail(
            f"Algorithm mismatch: STH claims {sth.get('alg')}, key is bound to {alg}"
        )
    if sth.get("kid") != public_key.get("kid"):
        return fail(
            f"Key ID mismatch: STH claims {sth.get('kid')}, key is {public_key.get('kid')}"
        )
    tree_size = sth.get("tree_size")
    if (
        not _is_int(tree_size)
        or tree_size < 0
        or tree_size > _MAX_SAFE_TREE_SIZE
        or _parse_hex32(sth.get("root_hash")) is None
    ):
        return fail("Malformed STH tree_size or root_hash")
    ledger_id = sth.get("ledger_id")
    if not isinstance(ledger_id, str) or len(ledger_id.strip()) == 0:
        return fail("Missing STH ledger_id")
    if _parse_rfc3339_utc_ms(sth.get("ts")) is None:
        return fail(f"Invalid STH RFC 3339 UTC timestamp: {str(sth.get('ts'))}")

    raw_sigs = sth.get("sigs")
    if not isinstance(raw_sigs, dict):
        return fail("Missing or malformed STH sigs")
    sigs = raw_sigs
    allowed_sig_keys = {"ecdsa-p256", "ed25519", "ml-dsa-65"}
    if any(k not in allowed_sig_keys for k in sigs):
        return fail("Unexpected signature component in STH sigs")
    if not _alg_requires_ecdsa(alg) and sigs.get("ecdsa-p256") is not None:
        return fail(f"Unexpected ecdsa-p256 signature on STH for algorithm {alg}")
    if not _alg_requires_ed25519(alg) and sigs.get("ed25519") is not None:
        return fail(f"Unexpected ed25519 signature on STH for algorithm {alg}")
    if not _alg_requires_mldsa65(alg) and sigs.get("ml-dsa-65") is not None:
        return fail(f"Unexpected ml-dsa-65 signature on STH for algorithm {alg}")

    body = _sth_body_from(sth)
    try:
        signing_input = compute_sth_signing_input(body)["signingInput"]
    except Exception as exc:
        return fail(f"STH canonicalization failed: {exc}")

    checks: dict[str, Any] = {}
    if _alg_requires_ecdsa(alg):
        checks["ecdsaP256Valid"] = _verify_p256_component(
            public_key.get("ecdsaP256"), sigs.get("ecdsa-p256"), signing_input
        )
    if _alg_requires_ed25519(alg):
        checks["ed25519Valid"] = _verify_ed25519_component(
            public_key.get("ed25519"), sigs.get("ed25519"), signing_input
        )
    if _alg_requires_mldsa65(alg):
        checks["mlDsa65Valid"] = _verify_mldsa65_component(
            public_key.get("mlDsa65"), sigs.get("ml-dsa-65"), signing_input
        )

    all_valid = all(bool(v) for v in checks.values())
    base = {
        "alg": sth.get("alg"),
        "kid": sth.get("kid"),
        "ledgerId": sth.get("ledger_id"),
        "treeSize": sth.get("tree_size"),
        "rootHash": sth.get("root_hash"),
        "checks": checks,
    }
    if not all_valid:
        base["valid"] = False
        base["error"] = "STH signature verification failed"
        return base
    base["valid"] = True
    return base


# ---------------------------------------------------------------------------
# STH witness co-signatures & split-view detection
# ---------------------------------------------------------------------------


def _sha256_hex_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _to_split_view_view(inp: dict[str, Any]) -> dict[str, Any]:
    if "sth" in inp:
        return inp
    signing_input = compute_sth_signing_input(_sth_body_from(inp))["signingInput"]
    return {
        "sth": inp,
        "sth_sha256": _sha256_hex_of(signing_input),
        "cosignatures": [],
    }


def detect_sth_split_view(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    view_a = _to_split_view_view(a)
    view_b = _to_split_view_view(b)
    a_sth = view_a["sth"]
    b_sth = view_b["sth"]
    detected = (
        a_sth.get("ledger_id") == b_sth.get("ledger_id")
        and a_sth.get("tree_size") == b_sth.get("tree_size")
        and a_sth.get("root_hash") != b_sth.get("root_hash")
    )
    if not detected:
        return {
            "detected": False,
            "ledgerId": a_sth.get("ledger_id"),
            "treeSize": a_sth.get("tree_size"),
            "equivocatingWitnesses": [],
        }
    kids_b = {c.get("kid") for c in view_b.get("cosignatures") or []}
    seen: set[str] = set()
    equivocating: list[str] = []
    for co in view_a.get("cosignatures") or []:
        kid = co.get("kid")
        if kid in kids_b and kid not in seen:
            seen.add(kid)
            equivocating.append(kid)
    return {
        "detected": True,
        "ledgerId": a_sth.get("ledger_id"),
        "treeSize": a_sth.get("tree_size"),
        "views": [view_a, view_b],
        "equivocatingWitnesses": equivocating,
    }


def co_sign_tree_head(
    sth: dict[str, Any], witness_private_key: dict[str, Any]
) -> dict[str, Any]:
    alg = witness_private_key.get("alg")
    if alg not in _WITNESS_HYBRID_ALGS:
        raise ValueError(f"principal_alg_not_permitted:witness:{alg}")
    if witness_private_key.get("kid") == sth.get("kid"):
        raise ValueError(
            f'Witness kid "{witness_private_key.get("kid")}" must differ from the gate kid'
        )
    signed = sign_canonical_object(
        CXP_STH_DOMAIN_PREFIX, _sth_body_from(sth), witness_private_key
    )
    return {
        "kid": witness_private_key["kid"],
        "alg": witness_private_key["alg"],
        "sigs": signed["sigs"],
    }


def _get_any(spec: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in spec:
            return spec[name]
    return default


def verify_sth_with_witnesses(spec: dict[str, Any]) -> dict[str, Any]:
    required_witnesses = _get_any(
        spec, "requiredWitnesses", "required_witnesses", default=CXP_DEFAULT_WITNESS_QUORUM
    )
    witnesses = _get_any(spec, "witnesses", default=[]) or []
    witness_keys = _get_any(spec, "witnessKeys", "witness_keys", default=[]) or []
    sth = spec["sth"]
    gate_key = _get_any(spec, "gateKey", "gate_key")

    sth_res = verify_tree_head(sth, gate_key)
    sth_valid = bool(sth_res.get("valid"))

    conflicting_sth = _get_any(spec, "conflictingSth", "conflicting_sth")
    split_view_evidence: dict[str, Any] | None = None
    if conflicting_sth is not None:
        conflicting_witnesses = (
            _get_any(spec, "conflictingWitnesses", "conflicting_witnesses", default=[]) or []
        )
        split_view_evidence = detect_sth_split_view(
            {
                "sth": sth,
                "sth_sha256": _sha256_hex_of(
                    compute_sth_signing_input(_sth_body_from(sth))["signingInput"]
                ),
                "cosignatures": witnesses,
            },
            {
                "sth": conflicting_sth,
                "sth_sha256": _sha256_hex_of(
                    compute_sth_signing_input(_sth_body_from(conflicting_sth))["signingInput"]
                ),
                "cosignatures": conflicting_witnesses,
            },
        )
    split_view_detected = bool(split_view_evidence and split_view_evidence.get("detected"))

    def result(
        *,
        valid: bool,
        witness_quorum_met: bool,
        witnesses_valid: int,
        checks: dict[str, bool],
        error: str | None = None,
        split_detected: bool = split_view_detected,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "valid": valid,
            "sthValid": sth_valid,
            "witnessQuorumMet": witness_quorum_met,
            "witnessesValid": witnesses_valid,
            "requiredWitnesses": required_witnesses,
            "splitViewDetected": split_detected,
            "checks": checks,
        }
        if split_view_evidence is not None:
            out["splitViewEvidence"] = split_view_evidence
        if error is not None:
            out["error"] = error
        return out

    if split_view_detected and split_view_evidence is not None:
        equiv = split_view_evidence.get("equivocatingWitnesses") or []
        suffix = f" (co-signed by {', '.join(equiv)})" if equiv else ""
        return result(
            valid=False,
            witness_quorum_met=False,
            witnesses_valid=0,
            checks={"sth": sth_valid, "witnessSignatures": False, "noSplitView": False},
            error=(
                "sth_split_view_detected: same ledger and tree_size with differing "
                f"root_hash{suffix}"
            ),
        )

    if not _is_int(required_witnesses) or required_witnesses < 1:
        return result(
            valid=False,
            witness_quorum_met=False,
            witnesses_valid=0,
            checks={"sth": sth_valid, "witnessSignatures": False, "noSplitView": True},
            error=f"Invalid witness quorum: {str(required_witnesses)}",
            split_detected=False,
        )

    if not sth_valid:
        return result(
            valid=False,
            witness_quorum_met=False,
            witnesses_valid=0,
            checks={"sth": False, "witnessSignatures": False, "noSplitView": True},
            error=(
                "sth_signature_invalid: "
                f"{sth_res.get('error') or 'STH verification failed'}"
            ),
            split_detected=False,
        )

    body = _sth_body_from(sth)
    seen: set[str] = set()
    problems: list[str] = []
    witnesses_valid = 0
    for co in witnesses:
        co_kid = co.get("kid")
        if co_kid == sth.get("kid"):
            problems.append(f"witness_kid_reuses_gate_kid:{co_kid}")
            continue
        if co_kid in seen:
            problems.append(f"witness_kid_duplicated:{co_kid}")
            continue
        seen.add(co_kid)
        co_alg = co.get("alg")
        if co_alg not in _WITNESS_HYBRID_ALGS:
            problems.append(f"principal_alg_not_permitted:witness:{co_alg}")
            continue
        key = next((k for k in witness_keys if k.get("kid") == co_kid), None)
        if key is None:
            problems.append(f"unknown_witness_key:{co_kid}")
            continue
        if key.get("alg") != co_alg:
            problems.append(f"signer_alg_mismatch:{co_alg}")
            continue
        ver = verify_canonical_object(
            CXP_STH_DOMAIN_PREFIX, body, co.get("sigs") or {}, key
        )
        if not ver.get("valid"):
            problems.append(f"sth_witness_signature_invalid:{co_kid}")
            continue
        witnesses_valid += 1

    witness_quorum_met = witnesses_valid >= required_witnesses
    checks = {
        "sth": sth_valid,
        "witnessSignatures": witness_quorum_met,
        "noSplitView": True,
    }
    if not witness_quorum_met:
        suffix = f" ({', '.join(problems)})" if problems else ""
        return result(
            valid=False,
            witness_quorum_met=False,
            witnesses_valid=witnesses_valid,
            checks=checks,
            error=f"witness_quorum_unmet: {witnesses_valid}/{required_witnesses}{suffix}",
            split_detected=False,
        )
    return result(
        valid=True,
        witness_quorum_met=True,
        witnesses_valid=witnesses_valid,
        checks=checks,
        split_detected=False,
    )
