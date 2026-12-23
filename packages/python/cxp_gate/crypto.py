"""
FIPS-ready cryptographic primitives for CXP/1.0 Python SDK.

Defaults to ECDSA-P256 (WebAuthn / Passkey / YubiKey / AWS KMS / FIPS 140-3 compatible)
and supports Ed25519 via the OpenSSL-backed `cryptography` library (never hand-rolled crypto).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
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
CXP_PQ_COMPLIANCE_ALG = "hybrid-ecdsa-p256-mldsa65"
CXP_CNSA20_ALG = "hybrid-ecdsa-p384-mldsa87"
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
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
ML_DSA_65_SECRET_KEY_BYTES = 4032
ML_DSA_65_SIGNATURE_BYTES = 3309
ML_DSA_65_SEED_BYTES = 32
ML_DSA_87_PUBLIC_KEY_BYTES = 2592
ML_DSA_87_SECRET_KEY_BYTES = 4896
ML_DSA_87_SIGNATURE_BYTES = 4627
ML_DSA_87_SEED_BYTES = 32

# Compatibility aliases for internal references.
_ML_DSA_65_PUBLIC_KEY_BYTES = ML_DSA_65_PUBLIC_KEY_BYTES
_ML_DSA_65_SIGNATURE_BYTES = ML_DSA_65_SIGNATURE_BYTES
_ML_DSA_87_PUBLIC_KEY_BYTES = ML_DSA_87_PUBLIC_KEY_BYTES
_ML_DSA_87_SIGNATURE_BYTES = ML_DSA_87_SIGNATURE_BYTES

# SPKI DER headers for FIPS 204 ML-DSA public keys.
ML_DSA_65_SPKI_HEADER = bytes.fromhex(
    "308207b2300b0609608648016503040312038207a100"
)
ML_DSA_87_SPKI_HEADER = bytes.fromhex(
    "30820a32300b060960864801650304031303820a2100"
)


class _AttrDict(dict):
    """Dict with attribute access, mirroring JS plain-object ergonomics."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:  # pragma: no cover - defensive
            raise AttributeError(name) from exc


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


def has_native_mldsa65() -> bool:
    """Python reports native support when the cryptography ML-DSA backend is available."""
    return mldsa is not None and hasattr(mldsa, "MLDSA65PrivateKey")


def has_native_mldsa87() -> bool:
    return mldsa is not None and hasattr(mldsa, "MLDSA87PrivateKey")


def get_mldsa65_backend() -> str:
    return "cryptography" if has_native_mldsa65() else "unavailable"


def encode_mldsa65_spki(raw_public_key: bytes) -> bytes:
    if len(raw_public_key) != ML_DSA_65_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"Expected {ML_DSA_65_PUBLIC_KEY_BYTES}-byte ML-DSA-65 public key, "
            f"got {len(raw_public_key)}"
        )
    return ML_DSA_65_SPKI_HEADER + bytes(raw_public_key)


def decode_mldsa65_spki(spki_der: bytes) -> bytes:
    expected_len = len(ML_DSA_65_SPKI_HEADER) + ML_DSA_65_PUBLIC_KEY_BYTES
    if len(spki_der) != expected_len:
        raise ValueError(f"Invalid ML-DSA-65 SPKI DER length: {len(spki_der)}")
    if bytes(spki_der[: len(ML_DSA_65_SPKI_HEADER)]) != ML_DSA_65_SPKI_HEADER:
        raise ValueError("Invalid ML-DSA-65 SPKI DER header or OID")
    return bytes(spki_der[len(ML_DSA_65_SPKI_HEADER) :])


def encode_mldsa87_spki(raw_public_key: bytes) -> bytes:
    if len(raw_public_key) != ML_DSA_87_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"Expected {ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, "
            f"got {len(raw_public_key)}"
        )
    return ML_DSA_87_SPKI_HEADER + bytes(raw_public_key)


def decode_mldsa87_spki(spki_der: bytes) -> bytes:
    expected_len = len(ML_DSA_87_SPKI_HEADER) + ML_DSA_87_PUBLIC_KEY_BYTES
    if len(spki_der) != expected_len:
        raise ValueError(f"Invalid ML-DSA-87 SPKI DER length: {len(spki_der)}")
    if bytes(spki_der[: len(ML_DSA_87_SPKI_HEADER)]) != ML_DSA_87_SPKI_HEADER:
        raise ValueError("Invalid ML-DSA-87 SPKI DER header or OID")
    return bytes(spki_der[len(ML_DSA_87_SPKI_HEADER) :])


def _normalize_mldsa_options(options: Any, default_context: bytes = b"") -> tuple[bytes, bytes | None]:
    if options is None:
        return default_context, None
    if isinstance(options, (bytes, bytearray, memoryview)):
        return bytes(options), None
    if isinstance(options, dict):
        ctx = options.get("context", default_context)
        if isinstance(ctx, str):
            ctx = ctx.encode("utf-8")
        rnd = options.get("rnd")
        return bytes(ctx), (bytes(rnd) if rnd is not None else None)
    raise TypeError("ML-DSA options must be a mapping, bytes context, or None")


def _validate_mldsa_rnd(rnd: bytes | None, alg: str) -> None:
    if rnd is None:
        return
    if len(rnd) != 32:
        raise ValueError(f"FIPS 204 {alg} signing randomness must be 32 bytes (got {len(rnd)})")
    if any(rnd):
        raise ValueError(
            f"FIPS 204 {alg} hedged signing randomness is not supported by the Python backend; "
            "omit rnd or pass 32 zero bytes for deterministic signing"
        )


def _mldsa_seed_bytes(secret_key: bytes | bytearray | memoryview, expected_len: int, alg: str) -> bytes:
    sk = bytes(secret_key)
    if len(sk) == 32:
        return sk
    raise ValueError(
        f"Expected {expected_len}-byte FIPS 204 {alg} secret key or 32-byte seed, got {len(sk)}"
    )


def ml_dsa65_key_gen(seed: bytes | bytearray | None = None) -> dict[str, Any]:
    if seed is not None and len(seed) != ML_DSA_65_SEED_BYTES:
        raise ValueError(f"ML-DSA-65 seed must be exactly {ML_DSA_65_SEED_BYTES} bytes")
    sk = (
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(seed))
        if seed is not None
        else mldsa.MLDSA65PrivateKey.generate()
    )
    secret = sk.private_bytes_raw()
    return {
        "publicKey": sk.public_key().public_bytes_raw(),
        "secretKey": secret,
        "seed": bytes(seed) if seed is not None else secret,
    }


def ml_dsa65_sign(
    secret_key: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    options: Any = None,
) -> bytes:
    context, rnd = _normalize_mldsa_options(options)
    if len(context) > 255:
        raise ValueError(
            f"FIPS 204 ML-DSA context string MUST NOT exceed 255 bytes (got {len(context)})"
        )
    _validate_mldsa_rnd(rnd, "ML-DSA-65")
    seed = _mldsa_seed_bytes(secret_key, ML_DSA_65_SECRET_KEY_BYTES, "ML-DSA-65")
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
    return sk.sign(bytes(message), context)


def ml_dsa65_verify(
    public_key: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    signature: bytes | bytearray | memoryview,
    context: Any = b"",
) -> bool:
    if isinstance(context, dict):
        context = context.get("context", b"")
    ctx = context.encode("utf-8") if isinstance(context, str) else bytes(context)
    if (
        len(public_key) != ML_DSA_65_PUBLIC_KEY_BYTES
        or len(signature) != ML_DSA_65_SIGNATURE_BYTES
        or len(ctx) > 255
    ):
        return False
    try:
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(bytes(public_key))
        pk.verify(bytes(signature), bytes(message), ctx)
        return True
    except Exception:
        return False


def ml_dsa87_key_gen(seed: bytes | bytearray | None = None) -> dict[str, Any]:
    if seed is not None and len(seed) != ML_DSA_87_SEED_BYTES:
        raise ValueError(f"ML-DSA-87 seed must be exactly {ML_DSA_87_SEED_BYTES} bytes")
    sk = (
        mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes(seed))
        if seed is not None
        else mldsa.MLDSA87PrivateKey.generate()
    )
    secret = sk.private_bytes_raw()
    return {
        "publicKey": sk.public_key().public_bytes_raw(),
        "secretKey": secret,
        "seed": bytes(seed) if seed is not None else secret,
    }


def ml_dsa87_sign(
    secret_key: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    options: Any = None,
) -> bytes:
    context, rnd = _normalize_mldsa_options(options)
    if len(context) > 255:
        raise ValueError(
            f"FIPS 204 ML-DSA context string MUST NOT exceed 255 bytes (got {len(context)})"
        )
    _validate_mldsa_rnd(rnd, "ML-DSA-87")
    seed = _mldsa_seed_bytes(secret_key, ML_DSA_87_SECRET_KEY_BYTES, "ML-DSA-87")
    sk = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
    return sk.sign(bytes(message), context)


def ml_dsa87_verify(
    public_key: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    signature: bytes | bytearray | memoryview,
    context: Any = b"",
) -> bool:
    if isinstance(context, dict):
        context = context.get("context", b"")
    ctx = context.encode("utf-8") if isinstance(context, str) else bytes(context)
    if (
        len(public_key) != ML_DSA_87_PUBLIC_KEY_BYTES
        or len(signature) != ML_DSA_87_SIGNATURE_BYTES
        or len(ctx) > 255
    ):
        return False
    try:
        pk = mldsa.MLDSA87PublicKey.from_public_bytes(bytes(public_key))
        pk.verify(bytes(signature), bytes(message), ctx)
        return True
    except Exception:
        return False


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_key_pair(
    kid: str | dict[str, Any] | None = None,
    alg: str = CXP_DEFAULT_ALG,
    created_at: str | None = None,
    *,
    ml_dsa65_seed: bytes | bytearray | None = None,
    ml_dsa87_seed: bytes | bytearray | None = None,
) -> dict[str, Any]:
    """Generates a CXP/1.0 keypair (default: ecdsa-p256; also supports ed25519).

    Accepts either positional ``(kid, alg, created_at)`` or a JS-style options mapping
    ``generate_key_pair({"alg": ..., "kid": ..., "createdAt": ..., "mlDsa65Seed": ...})``.
    """
    if isinstance(kid, dict):
        options = kid
        kid = options.get("kid")
        alg = options.get("alg", alg)
        created_at = options.get("createdAt", created_at)
        ml_dsa65_seed = options.get("mlDsa65Seed", ml_dsa65_seed)
        ml_dsa87_seed = options.get("mlDsa87Seed", ml_dsa87_seed)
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
        if ml_dsa65_seed is not None:
            seed = bytes(ml_dsa65_seed)
            if len(seed) != ML_DSA_65_SEED_BYTES:
                raise ValueError(f"ML-DSA-65 seed must be exactly {ML_DSA_65_SEED_BYTES} bytes")
            ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        else:
            ml = mldsa.MLDSA65PrivateKey.generate()
        pub["mlDsa65"] = to_b64u(ml.public_key().public_bytes_raw())
        priv["mlDsa65Seed"] = to_b64u(ml.private_bytes_raw())
    if _requires_mldsa87(alg):
        if ml_dsa87_seed is not None:
            seed = bytes(ml_dsa87_seed)
            if len(seed) != ML_DSA_87_SEED_BYTES:
                raise ValueError(f"ML-DSA-87 seed must be exactly {ML_DSA_87_SEED_BYTES} bytes")
            ml = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        else:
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
        if not isinstance(sk, ec.EllipticCurvePrivateKey) or not isinstance(sk.curve, ec.SECP256R1):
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
        if not isinstance(sk, ec.EllipticCurvePrivateKey) or not isinstance(sk.curve, ec.SECP384R1):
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
            if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP256R1 if size == 32 else ec.SECP384R1):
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


# ---------------------------------------------------------------------------
# CXP-001 Payload Signing, Header Parsing & Detached Receipt Envelopes
# (Python port of @cxp-js/sign payload helpers)
# ---------------------------------------------------------------------------

CXP_SIGNING_DOMAIN_PREFIX = "CXP/1.0\n"
DEFAULT_MAX_HEADER_BYTES = 4096
MAX_ALLOWED_HEADER_BYTES = 8192

_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z\Z")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
_SIG_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_FORBIDDEN_HEADER_KEYS = frozenset({"__proto__", "constructor", "prototype"})


def _parse_strict_rfc3339_utc_ms(ts: Any) -> int | None:
    if not isinstance(ts, str) or not _RFC3339_UTC_RE.match(ts):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(dt.timestamp() * 1000)


def _constant_time_string_equal(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


def _get_header_case_insensitive(headers: dict[str, str], name: str) -> str | None:
    lower = name.lower()
    for k, v in headers.items():
        if k.lower() == lower:
            return v
    return None


def measure_headers_bytes(headers: dict[str, Any]) -> int:
    """Measures serialized HTTP/1.1 header byte length (`Name: Value\r\n` per header)."""
    total = 0
    for k, v in headers.items():
        total += len(f"{k}: {v}\r\n".encode("utf-8"))
    return total


def _estimate_inline_header_bytes(
    kid: str, alg: str, ts: str, nonce: str, payload_sha256: str
) -> int:
    sig_value = f"v={CXP_VERSION};ts={ts};nonce={nonce};sha256={payload_sha256}"
    if _requires_ecdsa_p256(alg):
        sig_value += f";sig.ecdsa-p256={'A' * 86}"
    if _requires_ed25519(alg):
        sig_value += f";sig.ed25519={'A' * 86}"
    if _requires_ecdsa_p384(alg):
        sig_value += f";sig.ecdsa-p384={'A' * 128}"
    if _requires_mldsa65(alg):
        sig_value += f";sig.ml-dsa-65={'A' * 4412}"
    if _requires_mldsa87(alg):
        sig_value += f";sig.ml-dsa-87={'A' * 6170}"
    return measure_headers_bytes(
        {"X-CXP-Key-Id": kid, "X-CXP-Alg": alg, "X-CXP-Sig": sig_value}
    )


def parse_cxp_sig_header(header_value: str) -> dict[str, str]:
    """Parses the semicolon-delimited X-CXP-Sig header value fail-closed."""
    if not isinstance(header_value, str):
        raise SyntaxError("Invalid X-CXP-Sig header value")
    out: dict[str, str] = {}
    for segment in header_value.split(";"):
        eq_idx = segment.find("=")
        if eq_idx <= 0 or eq_idx == len(segment) - 1:
            raise SyntaxError(f'Invalid X-CXP-Sig parameter segment: "{segment}"')
        key = segment[:eq_idx]
        val = segment[eq_idx + 1 :]
        if not _SIG_KEY_RE.match(key) or key in _FORBIDDEN_HEADER_KEYS:
            raise SyntaxError(f'Invalid X-CXP-Sig parameter key: "{key}"')
        if any(ch.isspace() for ch in val):
            raise SyntaxError(f'Whitespace forbidden in X-CXP-Sig value for "{key}"')
        if key in out:
            raise SyntaxError(f'Duplicate X-CXP-Sig parameter key: "{key}"')
        out[key] = val
    return out


def compute_payload_hash(payload: Any) -> dict[str, Any]:
    """Canonicalizes a payload via RFC 8785 and computes its lowercase hex SHA-256 digest."""
    canonical_payload = canonicalize(payload)
    canonical_bytes = canonical_payload.encode("utf-8")
    return {
        "canonicalPayload": canonical_payload,
        "canonicalBytes": canonical_bytes,
        "payloadSha256": hashlib.sha256(canonical_bytes).hexdigest(),
    }


def compute_signing_input(context: dict[str, Any]) -> dict[str, Any]:
    """Constructs CXP/1.0 domain-separated Signing Input: UTF8("CXP/1.0\\n") || JCS_UTF8(context)."""
    canonical_context = canonicalize(context)
    signing_input = (
        CXP_SIGNING_DOMAIN_PREFIX.encode("utf-8") + canonical_context.encode("utf-8")
    )
    return {"canonicalContext": canonical_context, "signingInput": signing_input}


def _sign_bytes_with_key(signing_input: bytes, private_key: dict[str, Any]) -> dict[str, str]:
    alg = private_key.get("alg")
    if alg not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported algorithm: {alg}")
    sigs: dict[str, str] = {}
    if _requires_ecdsa_p256(alg):
        der = from_b64u(private_key["ecdsaP256"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ec.EllipticCurvePrivateKey) or not isinstance(sk.curve, ec.SECP256R1):
            raise TypeError("Expected ECDSA-P256 private key")
        der_sig = sk.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        sigs["ecdsa-p256"] = to_b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    if _requires_ed25519(alg):
        der = from_b64u(private_key["ed25519"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ed25519.Ed25519PrivateKey):
            raise TypeError("Expected Ed25519 private key")
        raw = sk.sign(signing_input)
        if len(raw) != _ED25519_SIG_BYTES:
            raise ValueError(f"Unexpected Ed25519 signature length: {len(raw)}")
        sigs["ed25519"] = to_b64u(raw)
    if _requires_ecdsa_p384(alg):
        der = from_b64u(private_key["ecdsaP384"])
        sk = serialization.load_der_private_key(der, password=None)
        if not isinstance(sk, ec.EllipticCurvePrivateKey) or not isinstance(sk.curve, ec.SECP384R1):
            raise TypeError("Expected ECDSA-P384 private key")
        der_sig = sk.sign(signing_input, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der_sig)
        sigs["ecdsa-p384"] = to_b64u(r.to_bytes(48, "big") + s.to_bytes(48, "big"))
    if _requires_mldsa65(alg):
        seed_field = "mlDsa65Seed" if "mlDsa65Seed" in private_key else "mlDsa65"
        seed = from_b64u(private_key[seed_field])
        if len(seed) != 32:
            raise ValueError(
                f"ML-DSA-65 signing requires a 32-byte seed (got {len(seed)} bytes)"
            )
        sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        raw = sk.sign(signing_input, ML_DSA_CONTEXT)
        if len(raw) != _ML_DSA_65_SIGNATURE_BYTES:
            raise ValueError(f"Unexpected ML-DSA-65 signature length: {len(raw)}")
        sigs["ml-dsa-65"] = to_b64u(raw)
    if _requires_mldsa87(alg):
        seed_field = "mlDsa87Seed" if "mlDsa87Seed" in private_key else "mlDsa87"
        seed = from_b64u(private_key[seed_field])
        if len(seed) != 32:
            raise ValueError(
                f"ML-DSA-87 signing requires a 32-byte seed (got {len(seed)} bytes)"
            )
        sk = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        raw = sk.sign(signing_input, ML_DSA_CONTEXT)
        if len(raw) != _ML_DSA_87_SIGNATURE_BYTES:
            raise ValueError(f"Unexpected ML-DSA-87 signature length: {len(raw)}")
        sigs["ml-dsa-87"] = to_b64u(raw)
    return sigs


def sign_payload(
    payload: Any,
    private_key: dict[str, Any],
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
    force_detached: bool = False,
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
) -> dict[str, Any]:
    """Signs a JSON payload using CXP/1.0, falling back to a detached receipt when needed."""
    if private_key.get("v") != CXP_VERSION:
        raise ValueError(f"Unsupported CXP key version: {str(private_key.get('v'))}")
    alg = private_key.get("alg")
    if alg not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported CXP algorithm: {str(alg)}")
    if not isinstance(max_header_bytes, int) or isinstance(max_header_bytes, bool):
        raise ValueError("max_header_bytes must be an integer")
    if max_header_bytes <= 0 or max_header_bytes > MAX_ALLOWED_HEADER_BYTES:
        raise ValueError(
            f"max_header_bytes must be between 1 and {MAX_ALLOWED_HEADER_BYTES} bytes "
            f"(got {max_header_bytes})"
        )
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if _parse_strict_rfc3339_utc_ms(ts) is None:
        raise ValueError(f'Invalid RFC 3339 UTC timestamp: "{ts}"')
    kid = private_key.get("kid")
    if not isinstance(kid, str) or not _SAFE_TOKEN_RE.match(kid):
        raise ValueError(f'Invalid CXP key identifier (kid): "{kid}"')
    nonce_val = nonce if nonce is not None else f"cxp_nonce_{secrets.token_hex(12)}"
    if (
        not isinstance(nonce_val, str)
        or not _SAFE_TOKEN_RE.match(nonce_val)
        or len(nonce_val) < 8
    ):
        raise ValueError(
            f'Invalid CXP nonce (must be 8-128 safe ASCII characters): "{nonce_val}"'
        )
    payload_hash = compute_payload_hash(payload)
    canonical_payload = payload_hash["canonicalPayload"]
    payload_sha256 = payload_hash["payloadSha256"]

    estimated = _estimate_inline_header_bytes(kid, alg, ts, nonce_val, payload_sha256)
    fallback = force_detached is True or estimated > max_header_bytes
    mode = "detached" if fallback else "inline"

    context = {
        "alg": alg,
        "kid": kid,
        "mode": mode,
        "nonce": nonce_val,
        "payload_sha256": payload_sha256,
        "ts": ts,
        "v": CXP_VERSION,
    }
    signing_input = compute_signing_input(context)["signingInput"]
    sigs = _sign_bytes_with_key(signing_input, private_key)

    if mode == "inline":
        sig_header = f"v={CXP_VERSION};ts={ts};nonce={nonce_val};sha256={payload_sha256}"
        for key_name in (
            "ecdsa-p256",
            "ed25519",
            "ecdsa-p384",
            "ml-dsa-65",
            "ml-dsa-87",
        ):
            if key_name in sigs:
                sig_header += f";sig.{key_name}={sigs[key_name]}"
        headers = {
            "X-CXP-Key-Id": kid,
            "X-CXP-Alg": alg,
            "X-CXP-Sig": sig_header,
        }
        header_bytes = measure_headers_bytes(headers)
        if header_bytes > max_header_bytes:
            raise ValueError(
                f"Inline headers ({header_bytes} B) exceeded max_header_bytes ({max_header_bytes} B)"
            )
        return {
            "v": CXP_VERSION,
            "mode": "inline",
            "alg": alg,
            "kid": kid,
            "ts": ts,
            "nonce": nonce_val,
            "payloadSha256": payload_sha256,
            "canonicalPayload": canonical_payload,
            "headers": headers,
            "headerBytes": header_bytes,
            "headerFallbackTriggered": False,
        }

    receipt = {
        "v": CXP_VERSION,
        "mode": "detached",
        "alg": alg,
        "kid": kid,
        "ts": ts,
        "nonce": nonce_val,
        "payload_sha256": payload_sha256,
        "sigs": sigs,
    }
    receipt_sha256 = hashlib.sha256(canonicalize_to_bytes(receipt)).hexdigest()
    headers = {
        "X-CXP-Key-Id": kid,
        "X-CXP-Alg": alg,
        "X-CXP-Sig": f"v={CXP_VERSION};mode=detached;receipt_sha256={receipt_sha256}",
    }
    header_bytes = measure_headers_bytes(headers)
    return {
        "v": CXP_VERSION,
        "mode": "detached",
        "alg": alg,
        "kid": kid,
        "ts": ts,
        "nonce": nonce_val,
        "payloadSha256": payload_sha256,
        "canonicalPayload": canonical_payload,
        "headers": headers,
        "headerBytes": header_bytes,
        "headerFallbackTriggered": True,
        "receipt": receipt,
        "receiptSha256": receipt_sha256,
    }


def _verify_p256_payload_sig(pub_b64: str, sig_b64: str, signing_input: bytes) -> bool:
    try:
        sig_bytes = from_b64u(sig_b64)
        if len(sig_bytes) != _ECDSA_P256_SIG_BYTES:
            return False
        pk = serialization.load_der_public_key(from_b64u(pub_b64))
        if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP256R1):
            return False
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        pk.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def _verify_ed25519_payload_sig(pub_b64: str, sig_b64: str, signing_input: bytes) -> bool:
    try:
        sig_bytes = from_b64u(sig_b64)
        if len(sig_bytes) != _ED25519_SIG_BYTES:
            return False
        pk = serialization.load_der_public_key(from_b64u(pub_b64))
        if not isinstance(pk, ed25519.Ed25519PublicKey):
            return False
        pk.verify(sig_bytes, signing_input)
        return True
    except Exception:
        return False


def _verify_p384_payload_sig(pub_b64: str, sig_b64: str, signing_input: bytes) -> bool:
    try:
        sig_bytes = from_b64u(sig_b64)
        if len(sig_bytes) != _ECDSA_P384_SIG_BYTES:
            return False
        pk = serialization.load_der_public_key(from_b64u(pub_b64))
        if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP384R1):
            return False
        r = int.from_bytes(sig_bytes[:48], "big")
        s = int.from_bytes(sig_bytes[48:], "big")
        pk.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA384()))
        return True
    except Exception:
        return False


def _verify_mldsa65_payload_sig(pub_b64: str, sig_b64: str, signing_input: bytes) -> bool:
    try:
        pk_bytes = from_b64u(pub_b64)
        sig_bytes = from_b64u(sig_b64)
        if (
            len(pk_bytes) != _ML_DSA_65_PUBLIC_KEY_BYTES
            or len(sig_bytes) != _ML_DSA_65_SIGNATURE_BYTES
        ):
            return False
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(pk_bytes)
        pk.verify(sig_bytes, signing_input, ML_DSA_CONTEXT)
        return True
    except Exception:
        return False


def _verify_mldsa87_payload_sig(pub_b64: str, sig_b64: str, signing_input: bytes) -> bool:
    try:
        pk_bytes = from_b64u(pub_b64)
        sig_bytes = from_b64u(sig_b64)
        if (
            len(pk_bytes) != _ML_DSA_87_PUBLIC_KEY_BYTES
            or len(sig_bytes) != _ML_DSA_87_SIGNATURE_BYTES
        ):
            return False
        pk = mldsa.MLDSA87PublicKey.from_public_bytes(pk_bytes)
        pk.verify(sig_bytes, signing_input, ML_DSA_CONTEXT)
        return True
    except Exception:
        return False


def verify_payload(
    payload: Any,
    input_obj: dict[str, Any],
    public_key: dict[str, Any],
    *,
    max_clock_skew_seconds: float | None = None,
    now_ms: int | None = None,
    is_replay_nonce: Any = None,
) -> dict[str, Any]:
    """Verifies a CXP/1.0 signed payload from inline headers or a detached receipt."""

    def fail(error: str, checks: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "valid": False,
            "checks": checks if checks is not None else {"payloadHashValid": False},
            "error": error,
        }

    if public_key.get("v") != CXP_VERSION:
        return fail(
            f"Unsupported public key CXP version: {str(public_key.get('v'))}"
        )
    alg_key = public_key.get("alg")
    if alg_key not in SUPPORTED_ALGS:
        return fail(f"Unsupported public key algorithm: {str(alg_key)}")

    try:
        computed_payload_sha256 = compute_payload_hash(payload)["payloadSha256"]
    except Exception as exc:
        return fail(f"Payload RFC 8785 canonicalization failed: {exc}")

    headers = input_obj.get("headers")
    receipt = input_obj.get("receipt")

    receipt_hash_valid: bool | None = None
    if receipt is not None:
        if not isinstance(receipt, dict):
            return fail("Invalid detached receipt")
        if receipt.get("v") != CXP_VERSION:
            return fail(f"Unsupported receipt version: {str(receipt.get('v'))}")
        if receipt.get("mode") != "detached":
            return fail(f"Invalid detached receipt mode: {str(receipt.get('mode'))}")
        r_alg = receipt.get("alg")
        if r_alg not in SUPPORTED_ALGS:
            return fail(f"Unsupported receipt algorithm: {str(r_alg)}")
        mode = "detached"
        alg = r_alg
        kid = receipt.get("kid")
        ts = receipt.get("ts")
        nonce = receipt.get("nonce")
        claimed_payload_sha256 = receipt.get("payload_sha256")
        rsigs = receipt.get("sigs") if isinstance(receipt.get("sigs"), dict) else {}
        ecdsa256_sig = rsigs.get("ecdsa-p256")
        ed25519_sig = rsigs.get("ed25519")
        ecdsa384_sig = rsigs.get("ecdsa-p384")
        mldsa65_sig = rsigs.get("ml-dsa-65")
        mldsa87_sig = rsigs.get("ml-dsa-87")

        if headers is not None:
            if not isinstance(headers, dict):
                return fail("Invalid headers")
            hdr_kid = _get_header_case_insensitive(headers, "X-CXP-Key-Id")
            hdr_alg = _get_header_case_insensitive(headers, "X-CXP-Alg")
            hdr_sig = _get_header_case_insensitive(headers, "X-CXP-Sig")
            if not hdr_kid or not hdr_alg or not hdr_sig:
                return fail(
                    "Missing required detached CXP headers (X-CXP-Key-Id, X-CXP-Alg, X-CXP-Sig)"
                )
            if hdr_kid != kid:
                return fail(
                    f"Header X-CXP-Key-Id ({hdr_kid}) does not match receipt kid ({kid})"
                )
            if hdr_alg != alg:
                return fail(
                    f"Header X-CXP-Alg ({hdr_alg}) does not match receipt alg ({alg})"
                )
            try:
                parsed = parse_cxp_sig_header(hdr_sig)
            except Exception as exc:
                return fail(f"Malformed X-CXP-Sig header: {exc}")
            if (
                parsed.get("v") != CXP_VERSION
                or parsed.get("mode") != "detached"
                or not parsed.get("receipt_sha256")
            ):
                return fail(
                    "X-CXP-Sig header does not declare v=1.0 and detached receipt_sha256"
                )
            try:
                computed_receipt_hash = hashlib.sha256(
                    canonicalize_to_bytes(receipt)
                ).hexdigest()
            except Exception as exc:
                return fail(f"Detached receipt canonicalization failed: {exc}")
            receipt_hash_valid = _constant_time_string_equal(
                parsed["receipt_sha256"], computed_receipt_hash
            )
            if not receipt_hash_valid:
                return fail(
                    "Detached receipt SHA-256 does not match X-CXP-Sig receipt_sha256",
                    {"payloadHashValid": False, "receiptHashValid": False},
                )
    elif headers is not None:
        if not isinstance(headers, dict):
            return fail("Invalid headers")
        hdr_kid = _get_header_case_insensitive(headers, "X-CXP-Key-Id")
        hdr_alg = _get_header_case_insensitive(headers, "X-CXP-Alg")
        hdr_sig = _get_header_case_insensitive(headers, "X-CXP-Sig")
        if not hdr_kid or not hdr_alg or not hdr_sig:
            return fail(
                "Missing required CXP-001 headers (X-CXP-Key-Id, X-CXP-Alg, X-CXP-Sig)"
            )
        if hdr_alg not in SUPPORTED_ALGS:
            return fail(f"Unsupported X-CXP-Alg header: {hdr_alg}")
        try:
            parsed = parse_cxp_sig_header(hdr_sig)
        except Exception as exc:
            return fail(f"Malformed X-CXP-Sig header: {exc}")
        if parsed.get("v") != CXP_VERSION:
            return fail(f"Unsupported X-CXP-Sig version: {str(parsed.get('v'))}")
        if parsed.get("mode") == "detached":
            return fail(
                "X-CXP-Sig indicates mode=detached, but no CXP-001 detached receipt was provided"
            )
        if not parsed.get("ts") or not parsed.get("nonce") or not parsed.get("sha256"):
            return fail("Missing required parameters (ts, nonce, sha256) in X-CXP-Sig header")
        mode = "inline"
        alg = hdr_alg
        kid = hdr_kid
        ts = parsed["ts"]
        nonce = parsed["nonce"]
        claimed_payload_sha256 = parsed["sha256"]
        ecdsa256_sig = parsed.get("sig.ecdsa-p256")
        ed25519_sig = parsed.get("sig.ed25519")
        ecdsa384_sig = parsed.get("sig.ecdsa-p384")
        mldsa65_sig = parsed.get("sig.ml-dsa-65")
        mldsa87_sig = parsed.get("sig.ml-dsa-87")
    else:
        return fail("Verification requires either CXP-001 headers or a CXP-001 detached receipt")

    if alg != alg_key:
        return fail(
            f"Algorithm mismatch: message claims {alg}, key is bound to {alg_key}"
        )
    if kid != public_key.get("kid"):
        return fail(
            f"Key ID mismatch: message claims {kid}, public key is {public_key.get('kid')}"
        )

    if not _requires_ecdsa_p256(alg) and ecdsa256_sig is not None:
        return fail(f"Unexpected ecdsa-p256 signature present for algorithm {alg}")
    if not _requires_ed25519(alg) and ed25519_sig is not None:
        return fail(f"Unexpected ed25519 signature present for algorithm {alg}")
    if not _requires_ecdsa_p384(alg) and ecdsa384_sig is not None:
        return fail(f"Unexpected ecdsa-p384 signature present for algorithm {alg}")
    if not _requires_mldsa65(alg) and mldsa65_sig is not None:
        return fail(f"Unexpected ml-dsa-65 signature present for algorithm {alg}")
    if not _requires_mldsa87(alg) and mldsa87_sig is not None:
        return fail(f"Unexpected ml-dsa-87 signature present for algorithm {alg}")

    parsed_ts = _parse_strict_rfc3339_utc_ms(ts)
    if parsed_ts is None:
        return fail(f"Invalid RFC 3339 UTC timestamp: {str(ts)}")
    if max_clock_skew_seconds is not None:
        current_ms = now_ms if now_ms is not None else int(datetime.now(timezone.utc).timestamp() * 1000)
        skew_sec = abs(current_ms - parsed_ts) / 1000
        if skew_sec > max_clock_skew_seconds:
            return fail(
                f"Timestamp skew ({skew_sec:.1f}s) exceeds max_clock_skew_seconds "
                f"({max_clock_skew_seconds}s)"
            )
    payload_hash_valid = _constant_time_string_equal(
        str(claimed_payload_sha256), computed_payload_sha256
    )
    if not payload_hash_valid:
        checks: dict[str, Any] = {"payloadHashValid": False}
        if receipt_hash_valid is not None:
            checks["receiptHashValid"] = receipt_hash_valid
        return fail(
            "Payload SHA-256 mismatch (payload was modified or canonicalization diverged)",
            checks,
        )

    context = {
        "alg": alg,
        "kid": kid,
        "mode": mode,
        "nonce": nonce,
        "payload_sha256": claimed_payload_sha256,
        "ts": ts,
        "v": CXP_VERSION,
    }
    try:
        signing_input = compute_signing_input(context)["signingInput"]
    except Exception as exc:
        return fail(f"Signing input canonicalization failed: {exc}")

    base_checks_prefix: dict[str, Any] = {"payloadHashValid": True}
    if receipt_hash_valid is not None:
        base_checks_prefix["receiptHashValid"] = receipt_hash_valid

    ecdsa256_valid: bool | None = None
    ed25519_valid: bool | None = None
    ecdsa384_valid: bool | None = None
    mldsa65_valid: bool | None = None
    mldsa87_valid: bool | None = None

    if _requires_ecdsa_p256(alg):
        if not public_key.get("ecdsaP256") or not ecdsa256_sig:
            c = dict(base_checks_prefix)
            c["ecdsaP256Valid"] = False
            return fail("Missing ECDSA-P256 public key or signature component", c)
        ecdsa256_valid = _verify_p256_payload_sig(
            str(public_key["ecdsaP256"]), str(ecdsa256_sig), signing_input
        )

    if _requires_ed25519(alg):
        if not public_key.get("ed25519") or not ed25519_sig:
            c = dict(base_checks_prefix)
            c["ed25519Valid"] = False
            return fail("Missing Ed25519 public key or signature component", c)
        ed25519_valid = _verify_ed25519_payload_sig(
            str(public_key["ed25519"]), str(ed25519_sig), signing_input
        )

    if _requires_ecdsa_p384(alg):
        if not public_key.get("ecdsaP384") or not ecdsa384_sig:
            c = dict(base_checks_prefix)
            c["ecdsaP384Valid"] = False
            return fail("Missing ECDSA-P384 public key or signature component", c)
        ecdsa384_valid = _verify_p384_payload_sig(
            str(public_key["ecdsaP384"]), str(ecdsa384_sig), signing_input
        )

    if _requires_mldsa65(alg):
        if not public_key.get("mlDsa65") or not mldsa65_sig:
            c = dict(base_checks_prefix)
            if ecdsa256_valid is not None:
                c["ecdsaP256Valid"] = ecdsa256_valid
            c["mlDsa65Valid"] = False
            return fail("Missing ML-DSA-65 public key or signature component", c)
        mldsa65_valid = _verify_mldsa65_payload_sig(
            str(public_key["mlDsa65"]), str(mldsa65_sig), signing_input
        )

    if _requires_mldsa87(alg):
        if not public_key.get("mlDsa87") or not mldsa87_sig:
            c = dict(base_checks_prefix)
            if ecdsa384_valid is not None:
                c["ecdsaP384Valid"] = ecdsa384_valid
            c["mlDsa87Valid"] = False
            return fail("Missing ML-DSA-87 public key or signature component", c)
        mldsa87_valid = _verify_mldsa87_payload_sig(
            str(public_key["mlDsa87"]), str(mldsa87_sig), signing_input
        )

    checks = dict(base_checks_prefix)
    if ecdsa256_valid is not None:
        checks["ecdsaP256Valid"] = ecdsa256_valid
    if ed25519_valid is not None:
        checks["ed25519Valid"] = ed25519_valid
    if ecdsa384_valid is not None:
        checks["ecdsaP384Valid"] = ecdsa384_valid
    if mldsa65_valid is not None:
        checks["mlDsa65Valid"] = mldsa65_valid
    if mldsa87_valid is not None:
        checks["mlDsa87Valid"] = mldsa87_valid

    all_valid = (
        (ecdsa256_valid is None or ecdsa256_valid)
        and (ed25519_valid is None or ed25519_valid)
        and (ecdsa384_valid is None or ecdsa384_valid)
        and (mldsa65_valid is None or mldsa65_valid)
        and (mldsa87_valid is None or mldsa87_valid)
    )
    base = {
        "valid": all_valid,
        "mode": mode,
        "alg": alg,
        "kid": kid,
        "ts": ts,
        "nonce": nonce,
        "payloadSha256": claimed_payload_sha256,
        "checks": checks,
    }
    if all_valid and is_replay_nonce is not None and is_replay_nonce(nonce, kid):
        return fail(f"Replay detected: nonce {nonce} already consumed for kid {kid}")

    if not all_valid:
        failed_parts: list[str] = []
        if ecdsa256_valid is False:
            failed_parts.append("ecdsa-p256")
        if ed25519_valid is False:
            failed_parts.append("ed25519")
        if ecdsa384_valid is False:
            failed_parts.append("ecdsa-p384")
        if mldsa65_valid is False:
            failed_parts.append("ml-dsa-65")
        if mldsa87_valid is False:
            failed_parts.append("ml-dsa-87")
        base["error"] = (
            f"Signature verification failed for component(s): {', '.join(failed_parts)}"
        )
    return base


class LocalSigner:
    """Async signer wrapper around an in-memory CXP private key.

    Mirrors ``createLocalSigner`` from ``@cxp-js/sign`` with both Pythonic and
    camelCase method aliases.
    """

    def __init__(self, private_key: dict[str, Any]) -> None:
        self._private_key = private_key
        self.kid = private_key.get("kid")
        self.alg = private_key.get("alg")

    async def sign_bytes(self, signing_input: bytes | bytearray | memoryview) -> dict[str, str]:
        return _sign_bytes_with_key(bytes(signing_input), self._private_key)

    signBytes = sign_bytes


def create_local_signer(private_key: dict[str, Any]) -> LocalSigner:
    """Wraps an in-memory CxpPrivateKey as an async signer."""
    return LocalSigner(private_key)


sdk_info: dict[str, Any] = _AttrDict(
    version=CXP_VERSION,
    defaultAlg=CXP_DEFAULT_ALG,
    mlDsa65Backend=get_mldsa65_backend(),
)
