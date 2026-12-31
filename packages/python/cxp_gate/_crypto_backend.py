"""Internal cryptographic backend dispatch for zero-dependency ``cxp-py``.

Classical curves (ECDSA P-256/P-384, Ed25519) are performed by OpenSSL 3
``libcrypto`` through stdlib ``ctypes`` (constant-time C/asm), or by the optional
``cryptography`` package when installed (``cxp-py[fast]``). If neither is
available the backend fails closed with an actionable error; ECDSA is never
hand-rolled in Python.

ML-DSA-65/87 uses native OpenSSL >= 3.5 when available, then optional
``cryptography`` ML-DSA, and finally the in-house pure-Python FIPS 204 fallback
in ``_mldsa.py``.
"""

from __future__ import annotations

import os
from typing import Any

from . import _mldsa

_P256 = "P-256"
_P384 = "P-384"
_MLDSA_PARAMS = {"ML-DSA-65": _mldsa.ML_DSA_65, "ML-DSA-87": _mldsa.ML_DSA_87}

_CRYPTOGRAPHY_CLASSICAL: Any = None
_CRYPTOGRAPHY_CLASSICAL_CHECKED = False
_CRYPTOGRAPHY_MLDSA: Any = None
_CRYPTOGRAPHY_MLDSA_CHECKED = False


def _import_cryptography_classical() -> Any:
    global _CRYPTOGRAPHY_CLASSICAL, _CRYPTOGRAPHY_CLASSICAL_CHECKED
    if _CRYPTOGRAPHY_CLASSICAL_CHECKED:
        return _CRYPTOGRAPHY_CLASSICAL
    _CRYPTOGRAPHY_CLASSICAL_CHECKED = True
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        from cryptography.hazmat.primitives.asymmetric.utils import (
            decode_dss_signature,
            encode_dss_signature,
        )

        _CRYPTOGRAPHY_CLASSICAL = {
            "InvalidSignature": InvalidSignature,
            "hashes": hashes,
            "serialization": serialization,
            "ec": ec,
            "ed25519": ed25519,
            "decode_dss_signature": decode_dss_signature,
            "encode_dss_signature": encode_dss_signature,
        }
    except Exception:
        _CRYPTOGRAPHY_CLASSICAL = None
    return _CRYPTOGRAPHY_CLASSICAL


def _import_cryptography_mldsa() -> Any:
    global _CRYPTOGRAPHY_MLDSA, _CRYPTOGRAPHY_MLDSA_CHECKED
    if _CRYPTOGRAPHY_MLDSA_CHECKED:
        return _CRYPTOGRAPHY_MLDSA
    _CRYPTOGRAPHY_MLDSA_CHECKED = True
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        if hasattr(mldsa, "MLDSA65PrivateKey") and hasattr(mldsa, "MLDSA87PrivateKey"):
            _CRYPTOGRAPHY_MLDSA = mldsa
        else:
            _CRYPTOGRAPHY_MLDSA = None
    except Exception:
        _CRYPTOGRAPHY_MLDSA = None
    return _CRYPTOGRAPHY_MLDSA


def _openssl_module() -> Any | None:
    try:
        from . import _openssl_ctypes

        return _openssl_ctypes
    except Exception:
        return None


def _openssl_available() -> bool:
    mod = _openssl_module()
    if mod is None:
        return False
    try:
        mod.bindings()
        return True
    except Exception:
        return False


def get_classical_backend() -> str:
    forced = os.environ.get("CXP_CLASSICAL_BACKEND", "").strip()
    if forced:
        if forced in ("openssl", "openssl-ctypes"):
            if not _openssl_available():
                raise RuntimeError(
                    "CXP_CLASSICAL_BACKEND=openssl-ctypes requested but OpenSSL 3 "
                    "libcrypto is unavailable; install Python with OpenSSL 3 or run: "
                    "pip install 'cxp-py[fast]'"
                )
            return "openssl-ctypes"
        if forced == "cryptography":
            if _import_cryptography_classical() is None:
                raise RuntimeError(
                    "CXP_CLASSICAL_BACKEND=cryptography requested but the optional "
                    "cryptography package is not installed; run: pip install 'cxp-py[fast]'"
                )
            return "cryptography"
        raise RuntimeError(f"Unknown CXP_CLASSICAL_BACKEND: {forced}")
    if _openssl_available():
        return "openssl-ctypes"
    if _import_cryptography_classical() is not None:
        return "cryptography"
    raise RuntimeError(
        "CXP requires OpenSSL 3.x libcrypto for constant-time ECDSA/Ed25519 "
        "(no insecure pure-Python fallback). Install Python linked with OpenSSL 3 "
        "(python.org/uv) or run: pip install 'cxp-py[fast]'"
    )


def get_mldsa_backend(name: str = "ML-DSA-65") -> str:
    forced = os.environ.get("CXP_MLDSA_BACKEND", "").strip()
    mod = _openssl_module()
    native_openssl = bool(mod and mod.has_native_mldsa(name))
    if forced:
        if forced in ("openssl", "openssl-native", "openssl-3.5-ctypes"):
            if not native_openssl:
                raise RuntimeError(
                    f"CXP_MLDSA_BACKEND={forced} requested but native OpenSSL "
                    f"{name} (OpenSSL >= 3.5) is unavailable"
                )
            return "openssl-native"
        if forced == "cryptography":
            if _import_cryptography_mldsa() is None:
                raise RuntimeError(
                    "CXP_MLDSA_BACKEND=cryptography requested but optional "
                    "cryptography ML-DSA support is not installed"
                )
            return "cryptography"
        if forced in ("pure-python", "pure"):
            return "pure-python"
        raise RuntimeError(f"Unknown CXP_MLDSA_BACKEND: {forced}")
    if native_openssl:
        return "openssl-native"
    if _import_cryptography_mldsa() is not None:
        return "cryptography"
    return "pure-python"


def has_native_mldsa(name: str = "ML-DSA-65") -> bool:
    return get_mldsa_backend(name) in ("openssl-native", "cryptography")


def _api() -> Any:
    return _openssl_module() if get_classical_backend() == "openssl-ctypes" else None


def generate_ec_keypair(curve: str) -> tuple[bytes, bytes]:
    api = _api()
    if api is not None:
        return api.generate_ec_keypair(curve)
    c = _import_cryptography_classical()
    ec = c["ec"]
    ser = c["serialization"]
    curve_cls = ec.SECP256R1() if curve == _P256 else ec.SECP384R1()
    sk = ec.generate_private_key(curve_cls)
    pub_der = sk.public_key().public_bytes(
        ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
    )
    priv_der = sk.private_bytes(
        ser.Encoding.DER,
        ser.PrivateFormat.PKCS8,
        ser.NoEncryption(),
    )
    return pub_der, priv_der


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    api = _api()
    if api is not None:
        return api.generate_ed25519_keypair()
    c = _import_cryptography_classical()
    ser = c["serialization"]
    sk = c["ed25519"].Ed25519PrivateKey.generate()
    pub_der = sk.public_key().public_bytes(
        ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
    )
    priv_der = sk.private_bytes(
        ser.Encoding.DER,
        ser.PrivateFormat.PKCS8,
        ser.NoEncryption(),
    )
    return pub_der, priv_der


def sign_ecdsa(priv_der: bytes, message: bytes, curve: str) -> bytes:
    api = _api()
    if api is not None:
        try:
            return api.sign_ecdsa(priv_der, message, curve)
        except TypeError:
            raise TypeError(f"Expected ECDSA-{curve} private key") from None
    c = _import_cryptography_classical()
    ec = c["ec"]
    ser = c["serialization"]
    hashes = c["hashes"]
    sk = ser.load_der_private_key(priv_der, password=None)
    expected = ec.SECP256R1 if curve == _P256 else ec.SECP384R1
    if not isinstance(sk, ec.EllipticCurvePrivateKey) or not isinstance(sk.curve, expected):
        raise TypeError(f"Expected ECDSA-{curve} private key")
    der_sig = sk.sign(
        message,
        ec.ECDSA(hashes.SHA256() if curve == _P256 else hashes.SHA384()),
    )
    r, s = c["decode_dss_signature"](der_sig)
    limb = 32 if curve == _P256 else 48
    return r.to_bytes(limb, "big") + s.to_bytes(limb, "big")


def sign_ed25519(priv_der: bytes, message: bytes) -> bytes:
    api = _api()
    if api is not None:
        try:
            return api.sign_ed25519(priv_der, message)
        except TypeError:
            raise TypeError("Expected Ed25519 private key") from None
    c = _import_cryptography_classical()
    sk = c["serialization"].load_der_private_key(priv_der, password=None)
    if not isinstance(sk, c["ed25519"].Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return sk.sign(message)


def check_ecdsa_public_key(pub_der: bytes, curve: str) -> bool:
    api = _api()
    if api is not None:
        try:
            pkey = api._load_public(pub_der)
            try:
                api._check_ec_curve(pkey, curve)
                return True
            finally:
                api.bindings().pkey_free(pkey)
        except Exception:
            return False
    c = _import_cryptography_classical()
    ec = c["ec"]
    try:
        pk = c["serialization"].load_der_public_key(pub_der)
        expected = ec.SECP256R1 if curve == _P256 else ec.SECP384R1
        return isinstance(pk, ec.EllipticCurvePublicKey) and isinstance(pk.curve, expected)
    except Exception:
        return False


def check_ed25519_public_key(pub_der: bytes) -> bool:
    api = _api()
    if api is not None:
        try:
            pkey = api._load_public(pub_der)
            try:
                return api.bindings().pkey_is_a(pkey, b"ED25519") == 1
            finally:
                api.bindings().pkey_free(pkey)
        except Exception:
            return False
    c = _import_cryptography_classical()
    try:
        pk = c["serialization"].load_der_public_key(pub_der)
        return isinstance(pk, c["ed25519"].Ed25519PublicKey)
    except Exception:
        return False


def verify_ecdsa(pub_der: bytes, message: bytes, signature: bytes, curve: str) -> bool:
    api = _api()
    if api is not None:
        try:
            return api.verify_ecdsa(pub_der, message, signature, curve)
        except Exception:
            return False
    c = _import_cryptography_classical()
    ec = c["ec"]
    hashes = c["hashes"]
    limb = 32 if curve == _P256 else 48
    if len(signature) != limb * 2:
        return False
    try:
        pk = c["serialization"].load_der_public_key(pub_der)
        expected = ec.SECP256R1 if curve == _P256 else ec.SECP384R1
        if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, expected):
            return False
        r = int.from_bytes(signature[:limb], "big")
        s = int.from_bytes(signature[limb:], "big")
        der_sig = c["encode_dss_signature"](r, s)
        pk.verify(
            der_sig,
            message,
            ec.ECDSA(hashes.SHA256() if curve == _P256 else hashes.SHA384()),
        )
        return True
    except Exception:
        return False


def verify_ed25519(pub_der: bytes, message: bytes, signature: bytes) -> bool:
    api = _api()
    if api is not None:
        try:
            return api.verify_ed25519(pub_der, message, signature)
        except Exception:
            return False
    if len(signature) != 64:
        return False
    c = _import_cryptography_classical()
    try:
        pk = c["serialization"].load_der_public_key(pub_der)
        if not isinstance(pk, c["ed25519"].Ed25519PublicKey):
            return False
        pk.verify(signature, message)
        return True
    except Exception:
        return False


def _pure_params(name: str) -> _mldsa.Params:
    try:
        return _MLDSA_PARAMS[name]
    except KeyError:
        raise ValueError(f"Unsupported ML-DSA parameter set: {name}") from None


def mldsa_keygen(name: str, seed: bytes | None = None) -> dict[str, bytes]:
    p = _pure_params(name)
    if seed is not None and len(seed) != 32:
        raise ValueError(f"{name} seed must be exactly 32 bytes")
    backend = get_mldsa_backend(name)
    if backend == "cryptography":
        mldsa = _import_cryptography_mldsa()
        cls = (
            mldsa.MLDSA65PrivateKey
            if name == "ML-DSA-65"
            else mldsa.MLDSA87PrivateKey
        )
        key = cls.from_seed_bytes(seed) if seed is not None else cls.generate()
        secret = key.private_bytes_raw()
        return {
            "publicKey": key.public_key().public_bytes_raw(),
            "secretKey": secret,
            "seed": bytes(seed) if seed is not None else secret,
        }
    secret_seed = bytes(seed) if seed is not None else os.urandom(32)
    public_key, _full_sk = _mldsa.keygen(p, secret_seed)
    return {"publicKey": public_key, "secretKey": secret_seed, "seed": secret_seed}


def mldsa_sign(
    name: str,
    secret_key: bytes,
    message: bytes,
    context: bytes,
    rnd: bytes | None = None,
) -> bytes:
    p = _pure_params(name)
    sk = bytes(secret_key)
    if len(context) > 255:
        raise ValueError(
            f"FIPS 204 ML-DSA context string MUST NOT exceed 255 bytes (got {len(context)})"
        )
    if rnd is not None and len(rnd) != 32:
        raise ValueError(
            f"FIPS 204 {name} signing randomness must be 32 bytes (got {len(rnd)})"
        )
    if len(sk) not in (32, p.sk_bytes):
        raise ValueError(
            f"Expected {p.sk_bytes}-byte FIPS 204 {name} secret key or 32-byte seed, got {len(sk)}"
        )
    backend = get_mldsa_backend(name)
    # Explicit rnd (deterministic KAT or caller-supplied hedging) and full
    # expanded secret keys are honored by the pure-Python FIPS 204 core.
    if rnd is not None or len(sk) != 32 or backend == "pure-python":
        full_sk = sk if len(sk) == p.sk_bytes else _mldsa.keygen(p, sk)[1]
        use_rnd = rnd if rnd is not None else os.urandom(32)
        return _mldsa.sign(p, full_sk, bytes(message), bytes(context), bytes(use_rnd))
    if backend == "cryptography":
        mldsa = _import_cryptography_mldsa()
        cls = (
            mldsa.MLDSA65PrivateKey
            if name == "ML-DSA-65"
            else mldsa.MLDSA87PrivateKey
        )
        key = cls.from_seed_bytes(sk)
        return key.sign(bytes(message), bytes(context))
    mod = _openssl_module()
    assert mod is not None
    return mod.sign_mldsa(name, sk, bytes(message), bytes(context))


def mldsa_verify(
    name: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
) -> bool:
    p = _pure_params(name)
    if (
        len(public_key) != p.pk_bytes
        or len(signature) != p.sig_bytes
        or len(context) > 255
    ):
        return False
    backend = get_mldsa_backend(name)
    try:
        if backend == "cryptography":
            mldsa = _import_cryptography_mldsa()
            cls = (
                mldsa.MLDSA65PublicKey
                if name == "ML-DSA-65"
                else mldsa.MLDSA87PublicKey
            )
            pk = cls.from_public_bytes(bytes(public_key))
            pk.verify(bytes(signature), bytes(message), bytes(context))
            return True
        if backend == "openssl-native":
            mod = _openssl_module()
            if mod is None:
                return False
            return bool(
                mod.verify_mldsa(
                    name,
                    bytes(public_key),
                    bytes(message),
                    bytes(signature),
                    bytes(context),
                )
            )
        return _mldsa.verify(
            p,
            bytes(public_key),
            bytes(message),
            bytes(signature),
            bytes(context),
        )
    except Exception:
        return False

