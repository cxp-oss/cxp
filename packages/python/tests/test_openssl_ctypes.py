"""OpenSSL libcrypto ctypes backend: leak stress, malformed DER, curve confusion."""

from __future__ import annotations

import gc
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import _openssl_ctypes as ossl  # noqa: E402


def _rss_bytes() -> int | None:
    try:
        with open("/proc/self/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        return None
    return None


class OpenSSLCtypesTests(unittest.TestCase):
    def setUp(self) -> None:
        try:
            ossl.bindings()
        except Exception as exc:  # pragma: no cover - non-OpenSSL platforms
            self.skipTest(f"OpenSSL libcrypto unavailable: {exc}")

    def test_sign_verify_and_curve_confusion(self) -> None:
        pub256, priv256 = ossl.generate_ec_keypair("P-256")
        pub384, priv384 = ossl.generate_ec_keypair("P-384")
        msg = b"cxp openssl ctypes"
        sig256 = ossl.sign_ecdsa(priv256, msg, "P-256")
        sig384 = ossl.sign_ecdsa(priv384, msg, "P-384")
        self.assertEqual(len(sig256), 64)
        self.assertEqual(len(sig384), 96)
        self.assertTrue(ossl.verify_ecdsa(pub256, msg, sig256, "P-256"))
        self.assertTrue(ossl.verify_ecdsa(pub384, msg, sig384, "P-384"))
        # Curve confusion: a valid P-256 key/signature must not verify as P-384.
        self.assertFalse(ossl.verify_ecdsa(pub256, msg, sig384, "P-384"))
        self.assertFalse(ossl.verify_ecdsa(pub384, msg, sig256, "P-256"))
        with self.assertRaises(Exception):
            ossl.sign_ecdsa(priv256, msg, "P-384")
        with self.assertRaises(Exception):
            ossl.sign_ecdsa(priv384, msg, "P-256")

        ed_pub, ed_priv = ossl.generate_ed25519_keypair()
        ed_sig = ossl.sign_ed25519(ed_priv, msg)
        self.assertTrue(ossl.verify_ed25519(ed_pub, msg, ed_sig))
        # Cross-algorithm key confusion must fail closed.
        self.assertFalse(ossl.verify_ed25519(pub256, msg, ed_sig))
        self.assertFalse(ossl.verify_ecdsa(ed_pub, msg, sig256, "P-256"))
        with self.assertRaises(Exception):
            ossl.sign_ed25519(priv256, msg)

    def test_malformed_der_spki_fuzz(self) -> None:
        pub256, priv256 = ossl.generate_ec_keypair("P-256")
        pub_ed, _ = ossl.generate_ed25519_keypair()
        rng = random.Random(0xC5F204)
        malformed = [
            b"",
            b"\x00",
            b"\x30\x00",
            b"\x30\x82\xff\xff",
            pub256[: len(pub256) // 2],
            pub256 + b"\x00",
            b"\xff" * 32,
        ]
        malformed.extend(bytes(rng.randrange(256) for _ in range(n)) for n in (1, 7, 31, 64, 128, 300))
        for der in malformed:
            self.assertFalse(ossl.verify_ecdsa(der, b"m", b"\x00" * 64, "P-256"))
            self.assertFalse(ossl.verify_ed25519(der, b"m", b"\x00" * 64))
        # Truncated/garbage signatures on valid keys fail closed.
        sig256 = ossl.sign_ecdsa(priv256, b"m", "P-256")
        for bad in (b"", b"\x00", sig256[:-1], sig256 + b"\x00", b"\xff" * 64):
            self.assertFalse(ossl.verify_ecdsa(pub256, b"m", bad, "P-256"))
        for bad in (b"", b"\x00", b"\x00" * 63, b"\x00" * 65, b"\xff" * 64):
            self.assertFalse(ossl.verify_ed25519(pub_ed, b"m", bad))
        self.assertFalse(ossl.verify_ed25519(pub_ed, b"m", b""))

    def test_signing_loop_does_not_leak_memory(self) -> None:
        if _rss_bytes() is None:
            self.skipTest("VmRSS unavailable on this platform")
        pub, priv = ossl.generate_ec_keypair("P-256")
        msg = b"cxp leak stress"
        for _ in range(100):
            sig = ossl.sign_ecdsa(priv, msg, "P-256")
            self.assertTrue(ossl.verify_ecdsa(pub, msg, sig, "P-256"))
        gc.collect()
        before = _rss_bytes()
        assert before is not None
        for i in range(10_000):
            sig = ossl.sign_ecdsa(priv, msg + str(i % 8).encode(), "P-256")
            self.assertTrue(ossl.verify_ecdsa(pub, msg + str(i % 8).encode(), sig, "P-256"))
        gc.collect()
        after = _rss_bytes()
        assert after is not None
        # A missing EVP_PKEY_free leaks megabytes over 10k iterations; allow slack
        # for allocator/cache warmup only.
        self.assertLess(after - before, 32 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
