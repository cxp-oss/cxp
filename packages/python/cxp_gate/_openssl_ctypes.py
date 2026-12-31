"""Minimal OpenSSL 3 ``libcrypto`` ctypes bindings for classical + native ML-DSA.

Loads the OpenSSL 3 library already linked into CPython (via ``_ssl``) using
platform-specific discovery, and exposes only the EVP_PKEY surface needed by
``cxp_gate``. Every native handle is released in ``finally`` blocks.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import sys
from pathlib import Path

from ._asn1 import der_to_p1363, p1363_to_der

c_void_p = ctypes.c_void_p
c_char_p = ctypes.c_char_p
c_int = ctypes.c_int
c_size_t = ctypes.c_size_t
c_ulong = ctypes.c_ulong
c_uint = ctypes.c_uint
c_long = ctypes.c_long
c_ubyte = ctypes.c_ubyte
POINTER = ctypes.POINTER

_OPENSSL_3_0 = 0x30000000
_OPENSSL_3_5 = 0x30500000


class OpenSSLCtypesError(RuntimeError):
    pass


class OSSL_PARAM(ctypes.Structure):
    _fields_ = [
        ("key", c_char_p),
        ("data_type", c_uint),
        ("data", c_void_p),
        ("data_size", c_size_t),
        ("return_size", c_size_t),
    ]


def _candidate_paths() -> list[str]:
    try:
        import _ssl  # noqa: F401
    except Exception:
        pass
    paths: list[str] = []
    if sys.platform == "linux":
        try:
            with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if "libcrypto" not in line:
                        continue
                    parts = line.rstrip("\n").split()
                    if not parts:
                        continue
                    candidate = parts[-1]
                    if candidate.endswith(" (deleted)"):
                        candidate = candidate[: -len(" (deleted)")]
                    if "/" in candidate and candidate not in paths:
                        paths.append(candidate)
        except OSError:
            pass
        paths.extend(["libcrypto.so.3"])
        found = ctypes.util.find_library("crypto")
        if found:
            paths.append(found)
    elif sys.platform == "darwin":
        ssl_path = None
        try:
            import _ssl

            if _ssl.__file__:
                ssl_path = Path(_ssl.__file__).resolve().parent
        except Exception:
            pass
        if ssl_path is not None:
            paths.extend(
                str(p)
                for p in (
                    ssl_path.parent / "lib" / "libcrypto.3.dylib",
                    ssl_path.parent.parent / "lib" / "libcrypto.3.dylib",
                )
            )
        paths.extend(
            [
                "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
                "libcrypto.3.dylib",
            ]
        )
    else:
        names = ["libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3.dll"]
        base = Path(sys.base_prefix) / "DLLs"
        dll_dirs = [base]
        try:
            import _ssl

            if _ssl.__file__:
                dll_dirs.append(Path(_ssl.__file__).resolve().parent)
        except Exception:
            pass
        for directory in dll_dirs:
            for name in names:
                paths.append(str(directory / name))
        paths.extend(names)
    return paths


def _load_libcrypto() -> ctypes.CDLL:
    errors: list[str] = []
    for path in _candidate_paths():
        try:
            loader = ctypes.WinDLL if sys.platform == "win32" else ctypes.CDLL
            lib = loader(path)
            version_num = lib.OpenSSL_version_num
            version_num.argtypes = []
            version_num.restype = c_ulong
            version_str = lib.OpenSSL_version
            version_str.argtypes = [c_int]
            version_str.restype = c_char_p
            num = int(version_num())
            name = version_str(0) or b""
            if num < _OPENSSL_3_0 or not name.startswith(b"OpenSSL 3."):
                raise OpenSSLCtypesError(
                    f"{path}: requires OpenSSL 3.x (found {name.decode('ascii', 'replace')!r})"
                )
            return lib
        except Exception as exc:
            errors.append(f"{path}: {exc}")
    detail = "; ".join(errors[:4]) or "no candidates found"
    raise OpenSSLCtypesError(f"OpenSSL 3 libcrypto not available ({detail})")


def _bind(lib: ctypes.CDLL, name: str, argtypes: list, restype):
    fn = getattr(lib, name)
    fn.argtypes = argtypes
    fn.restype = restype
    return fn


class _Bindings:
    def __init__(self, lib: ctypes.CDLL) -> None:
        self.lib = lib
        p = POINTER(c_ubyte)
        pp = POINTER(p)
        self.version_num = _bind(lib, "OpenSSL_version_num", [], c_ulong)
        self.version = _bind(lib, "OpenSSL_version", [c_int], c_char_p)
        self.pkey_ctx_new_from_name = _bind(
            lib, "EVP_PKEY_CTX_new_from_name", [c_void_p, c_char_p, c_char_p], c_void_p
        )
        self.pkey_ctx_free = _bind(lib, "EVP_PKEY_CTX_free", [c_void_p], None)
        self.pkey_ctx_set_group_name = _bind(
            lib, "EVP_PKEY_CTX_set_group_name", [c_void_p, c_char_p], c_int
        )
        self.pkey_keygen_init = _bind(lib, "EVP_PKEY_keygen_init", [c_void_p], c_int)
        self.pkey_keygen = _bind(
            lib, "EVP_PKEY_keygen", [c_void_p, POINTER(c_void_p)], c_int
        )
        self.pkey_free = _bind(lib, "EVP_PKEY_free", [c_void_p], None)
        self.pkey_is_a = _bind(lib, "EVP_PKEY_is_a", [c_void_p, c_char_p], c_int)
        self.pkey_get_utf8_string_param = _bind(
            lib,
            "EVP_PKEY_get_utf8_string_param",
            [c_void_p, c_char_p, c_char_p, c_size_t, POINTER(c_size_t)],
            c_int,
        )
        self.i2d_pubkey = _bind(lib, "i2d_PUBKEY", [c_void_p, pp], c_int)
        self.d2i_pubkey = _bind(lib, "d2i_PUBKEY", [POINTER(c_void_p), pp, c_long], c_void_p)
        self.pkey2pkcs8 = _bind(lib, "EVP_PKEY2PKCS8", [c_void_p], c_void_p)
        self.pkcs8_free = _bind(lib, "PKCS8_PRIV_KEY_INFO_free", [c_void_p], None)
        self.i2d_pkcs8 = _bind(lib, "i2d_PKCS8_PRIV_KEY_INFO", [c_void_p, pp], c_int)
        self.d2i_auto_private = _bind(
            lib, "d2i_AutoPrivateKey", [POINTER(c_void_p), pp, c_long], c_void_p
        )
        self.md_ctx_new = _bind(lib, "EVP_MD_CTX_new", [], c_void_p)
        self.md_ctx_free = _bind(lib, "EVP_MD_CTX_free", [c_void_p], None)
        self.digest_sign_init = _bind(
            lib,
            "EVP_DigestSignInit_ex",
            [c_void_p, POINTER(c_void_p), c_char_p, c_void_p, c_char_p, c_void_p, c_void_p],
            c_int,
        )
        self.digest_sign = _bind(
            lib,
            "EVP_DigestSign",
            [c_void_p, POINTER(c_ubyte), POINTER(c_size_t), c_void_p, c_size_t],
            c_int,
        )
        self.digest_verify_init = _bind(
            lib,
            "EVP_DigestVerifyInit_ex",
            [c_void_p, POINTER(c_void_p), c_char_p, c_void_p, c_char_p, c_void_p, c_void_p],
            c_int,
        )
        self.digest_verify = _bind(
            lib,
            "EVP_DigestVerify",
            [c_void_p, POINTER(c_ubyte), c_size_t, c_void_p, c_size_t],
            c_int,
        )
        self.pkey_ctx_set_params = _bind(
            lib, "EVP_PKEY_CTX_set_params", [c_void_p, POINTER(OSSL_PARAM)], c_int
        )
        self.param_utf8 = _bind(
            lib, "OSSL_PARAM_construct_utf8_string", [c_char_p, c_char_p, c_size_t], OSSL_PARAM
        )
        self.param_end = _bind(lib, "OSSL_PARAM_construct_end", [], OSSL_PARAM)
        for optional in (
            "EVP_PKEY_new_raw_public_key_ex",
            "EVP_PKEY_new_raw_private_key_ex",
        ):
            fn = getattr(lib, optional, None)
            if fn is not None:
                fn.argtypes = [c_void_p, c_char_p, c_char_p, c_void_p, c_size_t]
                fn.restype = c_void_p
            setattr(self, optional, fn)


_BINDINGS: _Bindings | None = None
_LOAD_ERROR: str | None = None


def bindings() -> _Bindings:
    global _BINDINGS, _LOAD_ERROR
    if _BINDINGS is not None:
        return _BINDINGS
    if _LOAD_ERROR is not None:
        raise OpenSSLCtypesError(_LOAD_ERROR)
    try:
        _BINDINGS = _Bindings(_load_libcrypto())
        return _BINDINGS
    except Exception as exc:
        _LOAD_ERROR = str(exc)
        raise OpenSSLCtypesError(_LOAD_ERROR) from exc


def _buffer(data: bytes):
    if len(data) == 0:
        return ctypes.create_string_buffer(1)
    return ctypes.create_string_buffer(data, len(data))


def _parse_der(fn, data: bytes) -> int:
    buf = _buffer(data)
    start = ctypes.addressof(buf)
    p = ctypes.cast(buf, POINTER(c_ubyte))
    pp = ctypes.pointer(p)
    handle = fn(None, pp, len(data))
    if not handle:
        raise ValueError("invalid DER key encoding")
    consumed = int(ctypes.cast(p, c_void_p).value or 0) - start
    if consumed != len(data):
        bindings().pkey_free(handle)
        raise ValueError("trailing data in DER key encoding")
    return int(handle)


def _encode_i2d(fn, handle) -> bytes:
    length = fn(handle, None)
    if length <= 0:
        raise ValueError("DER serialization failed")
    buf = (c_ubyte * length)()
    out = ctypes.cast(buf, POINTER(c_ubyte))
    pp = ctypes.pointer(out)
    written = fn(handle, pp)
    if written != length:
        raise ValueError("DER serialization length mismatch")
    return bytes(buf[:written])


def _generate_pkey(name: bytes, curve: bytes | None = None) -> int:
    b = bindings()
    ctx = b.pkey_ctx_new_from_name(None, name, None)
    if not ctx:
        raise ValueError(f"OpenSSL keygen context unavailable for {name!r}")
    try:
        if b.pkey_keygen_init(ctx) != 1:
            raise ValueError("failed to initialize keygen")
        if curve is not None and b.pkey_ctx_set_group_name(ctx, curve) != 1:
            raise ValueError("failed to select curve")
        pkey = c_void_p()
        if b.pkey_keygen(ctx, ctypes.byref(pkey)) != 1 or not pkey.value:
            raise ValueError("OpenSSL keygen failed")
        return int(pkey.value)
    finally:
        b.pkey_ctx_free(ctx)


def _encode_pubkey(pkey: int) -> bytes:
    return _encode_i2d(bindings().i2d_pubkey, pkey)


def _encode_pkcs8(pkey: int) -> bytes:
    b = bindings()
    p8 = b.pkey2pkcs8(pkey)
    if not p8:
        raise ValueError("failed to convert private key to PKCS#8")
    try:
        return _encode_i2d(b.i2d_pkcs8, p8)
    finally:
        b.pkcs8_free(p8)


def _load_public(der: bytes) -> int:
    return _parse_der(bindings().d2i_pubkey, der)


def _load_private(der: bytes) -> int:
    return _parse_der(bindings().d2i_auto_private, der)


def _check_ec_curve(pkey: int, expected: str) -> None:
    b = bindings()
    if b.pkey_is_a(pkey, b"EC") != 1:
        raise TypeError("Expected EC private/public key")
    out = ctypes.create_string_buffer(64)
    out_len = c_size_t(0)
    rc = b.pkey_get_utf8_string_param(
        pkey, b"group", out, 64, ctypes.byref(out_len)
    )
    if rc != 1:
        raise TypeError("Unable to determine EC key group")
    group = out.value.decode("ascii", "replace")
    allowed = (
        {"prime256v1", "secp256r1", "P-256"}
        if expected == "P-256"
        else {"secp384r1", "P-384"}
    )
    if group not in allowed:
        raise TypeError(f"Expected {expected} key, got {group}")


def _apply_context(b: _Bindings, pctx, context: bytes) -> None:
    key_buf = ctypes.create_string_buffer(b"context-string")
    if context:
        val_buf = ctypes.create_string_buffer(context, len(context))
        val_ptr = ctypes.cast(val_buf, c_char_p)
    else:
        val_buf = None
        val_ptr = c_char_p(b"")
    params = (OSSL_PARAM * 2)()
    params[0] = b.param_utf8(
        ctypes.cast(key_buf, c_char_p), val_ptr, len(context)
    )
    params[1] = b.param_end()
    if b.pkey_ctx_set_params(pctx, params) != 1:
        raise ValueError("failed to set signature context string")


def _digest_sign(
    pkey: int, message: bytes, md: bytes | None, context: bytes | None
) -> bytes:
    b = bindings()
    ctx = b.md_ctx_new()
    if not ctx:
        raise ValueError("EVP_MD_CTX_new failed")
    try:
        pctx = c_void_p()
        if b.digest_sign_init(
            ctx, ctypes.byref(pctx), md, None, None, pkey, None
        ) != 1:
            raise ValueError("EVP_DigestSignInit_ex failed")
        if context is not None:
            _apply_context(b, pctx, context)
        siglen = c_size_t(0)
        data = _buffer(message)
        dptr = ctypes.cast(data, c_void_p)
        if b.digest_sign(ctx, None, ctypes.byref(siglen), dptr, len(message)) != 1:
            raise ValueError("EVP_DigestSign length query failed")
        if siglen.value == 0 or siglen.value > 1_000_000:
            raise ValueError("invalid signature length")
        out = (c_ubyte * siglen.value)()
        if b.digest_sign(
            ctx, out, ctypes.byref(siglen), dptr, len(message)
        ) != 1:
            raise ValueError("EVP_DigestSign failed")
        return bytes(out[: siglen.value])
    finally:
        b.md_ctx_free(ctx)


def _digest_verify(
    pkey: int,
    message: bytes,
    signature: bytes,
    md: bytes | None,
    context: bytes | None,
) -> bool:
    b = bindings()
    ctx = b.md_ctx_new()
    if not ctx:
        return False
    try:
        pctx = c_void_p()
        if b.digest_verify_init(
            ctx, ctypes.byref(pctx), md, None, None, pkey, None
        ) != 1:
            return False
        if context is not None:
            _apply_context(b, pctx, context)
        data = _buffer(message)
        dptr = ctypes.cast(data, c_void_p)
        if signature:
            sig = (c_ubyte * len(signature)).from_buffer_copy(signature)
        else:
            sig = (c_ubyte * 1)()
        return (
            b.digest_verify(ctx, sig, len(signature), dptr, len(message)) == 1
        )
    except Exception:
        return False
    finally:
        b.md_ctx_free(ctx)


def generate_ec_keypair(curve: str) -> tuple[bytes, bytes]:
    curve_name = b"prime256v1" if curve == "P-256" else b"secp384r1"
    pkey = _generate_pkey(b"EC", curve_name)
    try:
        _check_ec_curve(pkey, curve)
        return _encode_pubkey(pkey), _encode_pkcs8(pkey)
    finally:
        bindings().pkey_free(pkey)


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    pkey = _generate_pkey(b"ED25519")
    try:
        return _encode_pubkey(pkey), _encode_pkcs8(pkey)
    finally:
        bindings().pkey_free(pkey)


def sign_ecdsa(priv_der: bytes, message: bytes, curve: str) -> bytes:
    b = bindings()
    pkey = _load_private(priv_der)
    try:
        _check_ec_curve(pkey, curve)
        md = b"SHA256" if curve == "P-256" else b"SHA384"
        der = _digest_sign(pkey, message, md, None)
        return der_to_p1363(der, 32 if curve == "P-256" else 48)
    finally:
        b.pkey_free(pkey)


def verify_ecdsa(
    pub_der: bytes, message: bytes, signature: bytes, curve: str
) -> bool:
    b = bindings()
    try:
        pkey = _load_public(pub_der)
    except Exception:
        return False
    try:
        _check_ec_curve(pkey, curve)
        limb = 32 if curve == "P-256" else 48
        try:
            der = p1363_to_der(signature, limb)
        except ValueError:
            return False
        md = b"SHA256" if curve == "P-256" else b"SHA384"
        return _digest_verify(pkey, message, der, md, None)
    except Exception:
        return False
    finally:
        b.pkey_free(pkey)


def sign_ed25519(priv_der: bytes, message: bytes) -> bytes:
    b = bindings()
    pkey = _load_private(priv_der)
    try:
        if b.pkey_is_a(pkey, b"ED25519") != 1:
            raise TypeError("Expected Ed25519 private key")
        sig = _digest_sign(pkey, message, None, None)
        if len(sig) != 64:
            raise ValueError(f"Unexpected Ed25519 signature length: {len(sig)}")
        return sig
    finally:
        b.pkey_free(pkey)


def verify_ed25519(pub_der: bytes, message: bytes, signature: bytes) -> bool:
    b = bindings()
    try:
        pkey = _load_public(pub_der)
    except Exception:
        return False
    try:
        if b.pkey_is_a(pkey, b"ED25519") != 1:
            return False
        if len(signature) != 64:
            return False
        return _digest_verify(pkey, message, signature, None, None)
    except Exception:
        return False
    finally:
        b.pkey_free(pkey)


_MLDSA_SIZES = {"ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}
_NATIVE_MLDSA_CACHE: dict[str, bool] = {}


def openssl_version_num() -> int:
    try:
        return int(bindings().version_num())
    except Exception:
        return 0


def has_native_mldsa(name: str) -> bool:
    cached = _NATIVE_MLDSA_CACHE.get(name)
    if cached is not None:
        return cached
    result = False
    try:
        b = bindings()
        if (
            int(b.version_num()) >= _OPENSSL_3_5
            and b.EVP_PKEY_new_raw_public_key_ex is not None
            and b.EVP_PKEY_new_raw_private_key_ex is not None
        ):
            pub_len = _MLDSA_SIZES[name][0]
            priv = b.EVP_PKEY_new_raw_private_key_ex(
                None, name.encode(), None, _buffer(b"\x00" * 32), 32
            )
            if priv:
                b.pkey_free(priv)
                pub = b.EVP_PKEY_new_raw_public_key_ex(
                    None, name.encode(), None, _buffer(b"\x00" * pub_len), pub_len
                )
                if pub:
                    b.pkey_free(pub)
                    result = True
    except Exception:
        result = False
    _NATIVE_MLDSA_CACHE[name] = result
    return result


def sign_mldsa(name: str, seed: bytes, message: bytes, context: bytes) -> bytes:
    b = bindings()
    if len(seed) != 32:
        raise ValueError("OpenSSL raw ML-DSA private key requires a 32-byte seed")
    fn = getattr(b, "EVP_PKEY_new_raw_private_key_ex", None)
    if fn is None:
        raise OpenSSLCtypesError("OpenSSL raw ML-DSA private keys unavailable")
    pkey = fn(None, name.encode(), None, _buffer(seed), len(seed))
    if not pkey:
        raise ValueError(f"OpenSSL rejected {name} seed")
    try:
        sig = _digest_sign(pkey, message, None, context)
        if len(sig) != _MLDSA_SIZES[name][1]:
            raise ValueError(f"Unexpected {name} signature length: {len(sig)}")
        return sig
    finally:
        b.pkey_free(pkey)


def verify_mldsa(
    name: str, public_key: bytes, message: bytes, signature: bytes, context: bytes
) -> bool:
    pub_len, sig_len = _MLDSA_SIZES.get(name, (0, 0))
    if len(public_key) != pub_len or len(signature) != sig_len:
        return False
    b = bindings()
    fn = getattr(b, "EVP_PKEY_new_raw_public_key_ex", None)
    if fn is None:
        return False
    try:
        pkey = fn(
            None, name.encode(), None, _buffer(public_key), len(public_key)
        )
        if not pkey:
            return False
        try:
            return _digest_verify(pkey, message, signature, None, context)
        finally:
            b.pkey_free(pkey)
    except Exception:
        return False
