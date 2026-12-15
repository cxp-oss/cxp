"""
FIPS-ready cryptographic primitives for CXP/1.0 Python SDK.

Defaults to ECDSA-P256 (WebAuthn / Passkey / YubiKey / AWS KMS / FIPS 140-3 compatible)
and supports Ed25519 via the OpenSSL-backed `cryptography` library (never hand-rolled crypto).
"""

from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .canonicalize import canonicalize, canonicalize_to_bytes

CXP_VERSION = "1.0"
CXP_DEFAULT_ALG = "ecdsa-p256"
SUPPORTED_ALGS = frozenset(
    {
        "ecdsa-p256",
        "ed25519",
        "ecdsa-p384",
        "hybrid-ecdsa-p256-mldsa65",
        "hybrid-ecdsa-p384-mldsa87",
        "mldsa65",
        "mldsa87",
    }
)
HYBRID_ALGORITHMS = frozenset(
    {"hybrid-ecdsa-p256-mldsa65", "hybrid-ecdsa-p384-mldsa87"}
)
MACHINE_PRINCIPAL_TYPES = frozenset({"ai-agent", "ci-runner", "external-saas"})
ML_DSA_CONTEXT = b"CXP-1.0"

_ECDSA_P256_SIG_BYTES = 64
_ECDSA_P384_SIG_BYTES = 96
_ED25519_SIG_BYTES = 64
_ML_DSA_65_PUBLIC_KEY_BYTES = 1952
_ML_DSA_65_SIGNATURE_BYTES = 3309
_ML_DSA_87_PUBLIC_KEY_BYTES = 2592
_ML_DSA_87_SIGNATURE_BYTES = 4627


def is_hybrid_algorithm(alg: str) -> bool:
    return alg in HYBRID_ALGORITHMS


def is_algorithm_permitted_for_principal(principal_type: str, alg: str) -> bool:
    """CXP-001 §3.2: the required profile is keyed on the principal class."""
    if principal_type == "human":
        return alg == "ecdsa-p256"
    if principal_type == "witness" or principal_type in MACHINE_PRINCIPAL_TYPES:
        return is_hybrid_algorithm(alg)
    return False


def algorithm_strength(alg: str) -> int:
    """Total order over signatures, weakest first; used only for non-downgrade comparison."""
    return {
        "ed25519": 1,
        "mldsa65": 1,
        "ecdsa-p256": 2,
        "hybrid-ecdsa-p256-mldsa65": 3,
        "mldsa87": 4,
        "hybrid-ecdsa-p384-mldsa87": 5,
    }.get(alg, 0)


def principal_algorithm_violation(entry: dict[str, Any]) -> str | None:
    """Returns the denial reason when a signer key violates the matrix, else None."""
    principal_type = entry.get("principal_type", "unknown")
    alg = entry.get("alg", "")
    if is_algorithm_permitted_for_principal(principal_type, alg):
        return None
    return f"principal_alg_not_permitted:{principal_type}:{alg}"


def _requires_ecdsa_p256(alg: str) -> bool:
    return alg in ("ecdsa-p256", "hybrid-ecdsa-p256-mldsa65")


def _requires_ecdsa_p384(alg: str) -> bool:
    return alg in ("ecdsa-p384", "hybrid-ecdsa-p384-mldsa87")


def _requires_ed25519(alg: str) -> bool:
    return alg == "ed25519"


def _requires_mldsa65(alg: str) -> bool:
    return alg in ("mldsa65", "hybrid-ecdsa-p256-mldsa65")


def _requires_mldsa87(alg: str) -> bool:
    return alg in ("mldsa87", "hybrid-ecdsa-p384-mldsa87")


def to_b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_b64u(encoded: str) -> bytes:
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    raw = base64.urlsafe_b64decode((encoded + pad).encode("ascii"))
    if to_b64u(raw) != encoded:
        raise ValueError("Non-canonical base64url encoding")
    return raw


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_key_pair(
    kid: str | None = None,
    alg: str = CXP_DEFAULT_ALG,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Generates a CXP/1.0 keypair (default: ecdsa-p256; also supports ed25519)."""
    if alg not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported algorithm for Python live mandates: {alg}")

    kid = kid or f"cxp_{os.urandom(8).hex()}"
    created_at = created_at or now_utc_iso()

    pub: dict[str, Any] = {"v": CXP_VERSION, "kid": kid, "alg": alg, "createdAt": created_at}
    priv: dict[str, Any] = {"v": CXP_VERSION, "kid": kid, "alg": alg, "createdAt": created_at}

    def _add_ecdsa(curve: Any, field: str) -> None:
        sk = ec.generate_private_key(curve)
        pub_der = sk.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_der = sk.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub[field] = to_b64u(pub_der)
        priv[field] = to_b64u(priv_der)

    if _requires_ecdsa_p256(alg):
        _add_ecdsa(ec.SECP256R1(), "ecdsaP256")
    if _requires_ed25519(alg):
        sk = ed25519.Ed25519PrivateKey.generate()
        pub_der = sk.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_der = sk.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub["ed25519"] = to_b64u(pub_der)
        priv["ed25519"] = to_b64u(priv_der)
    if _requires_ecdsa_p384(alg):
        _add_ecdsa(ec.SECP384R1(), "ecdsaP384")
    if _requires_mldsa65(alg):
        ml = mldsa.MLDSA65PrivateKey.generate()
        pub["mlDsa65"] = to_b64u(ml.public_key().public_bytes_raw())
        priv["mlDsa65Seed"] = to_b64u(ml.private_bytes_raw())
    if _requires_mldsa87(alg):
        ml = mldsa.MLDSA87PrivateKey.generate()
        pub["mlDsa87"] = to_b64u(ml.public_key().public_bytes_raw())
        priv["mlDsa87Seed"] = to_b64u(ml.private_bytes_raw())

    return {"kid": kid, "alg": alg, "publicKey": pub, "privateKey": priv}


def sign_canonical_object(
    domain_prefix: str,
    body: Any,
    private_key: dict[str, Any],
) -> dict[str, Any]:
    """Signs a JSON object under an ASCII domain separator using RFC 8785 canonicalization."""
    if not domain_prefix or not domain_prefix.endswith("\n"):
        raise ValueError("domain_prefix must end with '\\n'")
    alg = private_key.get("alg")
    if alg not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported algorithm: {alg}")

    canon = canonicalize(body)
    body_bytes = canon.encode("utf-8")
    digest = sha256_hex(body_bytes)
    signing_input = domain_prefix.encode("utf-8") + body_bytes

    sigs: dict[str, str] = {}
    if _requires_ecdsa_p256(alg):
        der = from_b64u(private_key["ecdsaP256"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ec.EllipticCurvePrivateKey):
            raise TypeError("Expected ECDSA-P256 private key")
        der_sig = sk.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        # IEEE P1363 fixed 64-byte r || s (interoperable with @cxp-js/sign)
        p1363_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        sigs["ecdsa-p256"] = to_b64u(p1363_sig)
    if _requires_ed25519(alg):
        der = from_b64u(private_key["ed25519"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ed25519.Ed25519PrivateKey):
            raise TypeError("Expected Ed25519 private key")
        sigs["ed25519"] = to_b64u(sk.sign(signing_input))
    if _requires_ecdsa_p384(alg):
        der = from_b64u(private_key["ecdsaP384"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ec.EllipticCurvePrivateKey):
            raise TypeError("Expected ECDSA-P384 private key")
        der_sig = sk.sign(signing_input, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der_sig)
        p1363_sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
        sigs["ecdsa-p384"] = to_b64u(p1363_sig)
    if _requires_mldsa65(alg):
        seed_field = "mlDsa65Seed" if "mlDsa65Seed" in private_key else "mlDsa65"
        seed = from_b64u(private_key[seed_field])
        if len(seed) != 32:
            raise ValueError("Expected a 32-byte ML-DSA-65 seed")
        sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        sigs["ml-dsa-65"] = to_b64u(sk.sign(signing_input, ML_DSA_CONTEXT))
    if _requires_mldsa87(alg):
        seed_field = "mlDsa87Seed" if "mlDsa87Seed" in private_key else "mlDsa87"
        seed = from_b64u(private_key[seed_field])
        if len(seed) != 32:
            raise ValueError("Expected a 32-byte ML-DSA-87 seed")
        sk = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        sigs["ml-dsa-87"] = to_b64u(sk.sign(signing_input, ML_DSA_CONTEXT))

    return {"canonical": canon, "sha256": digest, "sigs": sigs}


def verify_canonical_object(
    domain_prefix: str,
    body: Any,
    sigs: dict[str, str],
    public_key: dict[str, Any],
) -> dict[str, Any]:
    """Verifies a domain-separated canonical signature set fail-closed."""
    if not domain_prefix or not domain_prefix.endswith("\n"):
        return {"valid": False, "error": "Invalid domain_prefix"}
    alg = public_key.get("alg")
    if alg not in SUPPORTED_ALGS:
        return {"valid": False, "error": f"Unsupported algorithm: {alg}"}

    try:
        body_bytes = canonicalize_to_bytes(body)
        digest = sha256_hex(body_bytes)
    except Exception as exc:
        return {"valid": False, "error": f"Canonicalization failed: {exc}"}

    expected_sig_keys: dict[str, set[str]] = {
        "ecdsa-p256": {"ecdsa-p256"},
        "ed25519": {"ed25519"},
        "ecdsa-p384": {"ecdsa-p384"},
        "mldsa65": {"ml-dsa-65"},
        "mldsa87": {"ml-dsa-87"},
        "hybrid-ecdsa-p256-mldsa65": {"ecdsa-p256", "ml-dsa-65"},
        "hybrid-ecdsa-p384-mldsa87": {"ecdsa-p384", "ml-dsa-87"},
    }
    allowed = expected_sig_keys[alg]
    for k in sigs.keys():
        if k not in allowed:
            return {"valid": False, "sha256": digest, "error": f"Unexpected {k} signature for {alg}"}
    for k in allowed:
        if k not in sigs:
            return {"valid": False, "sha256": digest, "error": f"Missing {k} signature for {alg}"}

    signing_input = domain_prefix.encode("utf-8") + body_bytes

    def _verify_ecdsa(field: str, sig_field: str, size: int, hash_alg: Any) -> str | None:
        pub_b64 = public_key.get(field)
        sig_b64 = sigs.get(sig_field)
        if not pub_b64 or not sig_b64:
            return f"Missing {sig_field} public key or signature"
        try:
            sig_bytes = from_b64u(sig_b64)
            if len(sig_bytes) != size * 2:
                return f"Invalid {sig_field} signature length"
            r = int.from_bytes(sig_bytes[:size], "big")
            s = int.from_bytes(sig_bytes[size:], "big")
            der_sig = encode_dss_signature(r, s)
            pk = serialization.load_der_public_key(from_b64u(pub_b64))
            if not isinstance(pk, ec.EllipticCurvePublicKey):
                return f"Invalid {sig_field} public key type"
            pk.verify(der_sig, signing_input, ec.ECDSA(hash_alg()))
        except InvalidSignature:
            return f"{sig_field} signature invalid"
        except Exception:
            return f"{sig_field} signature verification failed"
        return None

    def _verify_ed25519() -> str | None:
        pub_b64 = public_key.get("ed25519")
        sig_b64 = sigs.get("ed25519")
        if not pub_b64 or not sig_b64:
            return "Missing Ed25519 public key or signature"
        try:
            sig_bytes = from_b64u(sig_b64)
            if len(sig_bytes) != _ED25519_SIG_BYTES:
                return "Invalid Ed25519 signature length"
            pk = serialization.load_der_public_key(from_b64u(pub_b64))
            if not isinstance(pk, ed25519.Ed25519PublicKey):
                return "Invalid Ed25519 public key type"
            pk.verify(sig_bytes, signing_input)
        except InvalidSignature:
            return "Ed25519 signature invalid"
        except Exception:
            return "Ed25519 signature verification failed"
        return None

    def _verify_mldsa(field: str, sig_field: str, cls: Any, expected_sig_bytes: int) -> str | None:
        pub_b64 = public_key.get(field)
        sig_b64 = sigs.get(sig_field)
        if not pub_b64 or not sig_b64:
            return f"Missing {sig_field} public key or signature"
        try:
            pk_bytes = from_b64u(pub_b64)
            sig_bytes = from_b64u(sig_b64)
            if len(sig_bytes) != expected_sig_bytes:
                return f"Invalid {sig_field} signature length"
            pk = cls.from_public_bytes(pk_bytes)
            pk.verify(sig_bytes, signing_input, ML_DSA_CONTEXT)
        except InvalidSignature:
            return f"{sig_field} signature invalid"
        except Exception:
            return f"{sig_field} signature verification failed"
        return None

    error: str | None = None
    if alg == "ecdsa-p256" or alg == "hybrid-ecdsa-p256-mldsa65":
        error = _verify_ecdsa("ecdsaP256", "ecdsa-p256", 32, hashes.SHA256)
    if error is None and (alg == "ecdsa-p384" or alg == "hybrid-ecdsa-p384-mldsa87"):
        error = _verify_ecdsa("ecdsaP384", "ecdsa-p384", 48, hashes.SHA384)
    if error is None and alg == "ed25519":
        error = _verify_ed25519()
    if error is None and (alg == "mldsa65" or alg == "hybrid-ecdsa-p256-mldsa65"):
        error = _verify_mldsa("mlDsa65", "ml-dsa-65", mldsa.MLDSA65PublicKey, _ML_DSA_65_SIGNATURE_BYTES)
    if error is None and (alg == "mldsa87" or alg == "hybrid-ecdsa-p384-mldsa87"):
        error = _verify_mldsa("mlDsa87", "ml-dsa-87", mldsa.MLDSA87PublicKey, _ML_DSA_87_SIGNATURE_BYTES)
    if error is not None:
        return {"valid": False, "sha256": digest, "error": error}

    return {"valid": True, "sha256": digest}
