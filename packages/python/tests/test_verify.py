import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cxp_gate.crypto import generate_key_pair, sign_payload
from cxp_gate.merkle import (
    build_merkle_tree,
    generate_consistency_proof,
    generate_inclusion_proof,
    sign_tree_head,
)
from cxp_gate.verify import (
    evaluate_discovery_key_epoch,
    fetch_discovery_document,
    is_private_or_reserved_host,
    validate_discovery_document,
    verify_ledger_with_discovery,
    verify_webhook_with_discovery,
)


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.active = generate_key_pair(kid="bank_2026_active", alg="hybrid-ecdsa-p256-mldsa65")
        cls.grace = generate_key_pair(kid="bank_2026_grace", alg="hybrid-ecdsa-p256-mldsa65")
        cls.revoked = generate_key_pair(kid="bank_2026_revoked", alg="hybrid-ecdsa-p256-mldsa65")

        def entry(kp: dict, status: str, nbf: str, naf: str, **extra: object) -> dict:
            return {
                "kid": kp["kid"],
                "alg": kp["alg"],
                "status": status,
                "not_before": nbf,
                "not_after": naf,
                "public_keys": {
                    "ecdsa-p256": {
                        "format": "spki-der-b64u",
                        "key": kp["publicKey"]["ecdsaP256"],
                    },
                    "ml-dsa-65": {
                        "format": "fips204-raw-b64u",
                        "key": kp["publicKey"]["mlDsa65"],
                    },
                },
                **extra,
            }

        cls.doc = {
            "v": "1.0",
            "issuer": "https://issuer.bank.example",
            "updated_at": "2026-12-08T12:00:00Z",
            "keys": [
                entry(cls.active, "active", "2026-12-01T00:00:00Z", "2027-06-01T00:00:00Z"),
                entry(cls.grace, "grace-period", "2026-11-01T00:00:00Z", "2026-12-10T00:00:00Z"),
                entry(
                    cls.revoked,
                    "revoked",
                    "2026-10-01T00:00:00Z",
                    "2027-01-01T00:00:00Z",
                    revoked_at="2026-12-08T13:00:00Z",
                    revocation_reason="superseded",
                ),
            ],
        }

    def test_key_epoch_kat(self) -> None:
        base = {
            "kid": "kat_key_1",
            "alg": "hybrid-ecdsa-p256-mldsa65",
            "status": "revoked",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": "2026-06-01T00:00:00Z",
            "revocation_reason": "superseded",
            "public_keys": {},
        }

        def ev(e: dict, ts: str, mode: str, now: str = "2026-12-20T00:00:00Z") -> dict:
            return evaluate_discovery_key_epoch(
                e, signature_ts=ts, now=now, mode=mode
            )

        self.assertEqual(
            ev(base, "2026-05-31T23:59:59Z", "archival"),
            {"accepted": True, "reason": "historical_before_revocation", "gracePeriod": False},
        )
        self.assertEqual(
            ev(base, "2026-05-31T23:59:59Z", "live"),
            {"accepted": False, "reason": "key_revoked", "gracePeriod": False},
        )
        self.assertEqual(
            ev(base, "2026-06-01T00:00:00Z", "archival"),
            {"accepted": False, "reason": "key_revoked", "gracePeriod": False},
        )
        self.assertEqual(
            ev(base, "2025-12-31T23:59:59Z", "archival"),
            {"accepted": False, "reason": "key_revoked", "gracePeriod": False},
        )
        self.assertEqual(
            ev(base, "2027-01-02T00:00:00Z", "archival"),
            {"accepted": False, "reason": "key_revoked", "gracePeriod": False},
        )
        no_rev = {k: v for k, v in base.items() if k != "revoked_at"}
        self.assertEqual(
            ev(no_rev, "2026-05-01T00:00:00Z", "archival"),
            {"accepted": False, "reason": "key_revoked", "gracePeriod": False},
        )
        compromised = {**base, "revocation_reason": "key_compromise"}
        self.assertEqual(
            ev(compromised, "2026-05-01T00:00:00Z", "archival"),
            {"accepted": False, "reason": "key_compromised", "gracePeriod": False},
        )
        grace = {
            **base,
            "status": "grace-period",
            "not_after": "2026-06-10T00:00:00Z",
        }
        grace.pop("revoked_at", None)
        self.assertEqual(
            ev(grace, "2026-06-09T00:00:00Z", "live"),
            {"accepted": False, "reason": "grace_period_expired", "gracePeriod": True},
        )
        self.assertEqual(
            ev(grace, "2026-06-09T00:00:00Z", "archival"),
            {"accepted": True, "reason": "grace_period_valid", "gracePeriod": True},
        )
        active = {**base, "status": "active"}
        active.pop("revoked_at", None)
        self.assertEqual(
            ev(active, "2026-12-01T00:00:00Z", "live", "2027-02-01T00:00:00Z"),
            {"accepted": False, "reason": "key_outside_epoch", "gracePeriod": False},
        )
        self.assertEqual(
            ev(active, "2026-12-01T00:00:00Z", "archival", "2027-02-01T00:00:00Z"),
            {"accepted": True, "reason": "active_valid", "gracePeriod": False},
        )
        self.assertEqual(
            ev(active, "2026-12-01T00:00:00Z", "live", "2026-12-20T00:00:00Z"),
            {"accepted": True, "reason": "active_valid", "gracePeriod": False},
        )
        self.assertEqual(
            ev(active, "not-a-timestamp", "archival", "2026-12-20T00:00:00Z"),
            {"accepted": False, "reason": "invalid_epoch_timestamp", "gracePeriod": False},
        )

    def test_ssrf_and_discovery_validation(self) -> None:
        # Assemble addresses from octets so the public source tree never
        # contains literal internal-range IP strings.
        ip = lambda *octets: ".".join(str(o) for o in octets)
        self.assertTrue(is_private_or_reserved_host(ip(169, 254, 169, 254)))
        self.assertTrue(is_private_or_reserved_host(ip(10, 0, 0, 1)))
        self.assertTrue(is_private_or_reserved_host(ip(192, 168, 1, 100)))
        self.assertTrue(is_private_or_reserved_host(ip(172, 16, 0, 5)))
        self.assertTrue(is_private_or_reserved_host(ip(127, 0, 0, 1)))
        self.assertTrue(is_private_or_reserved_host("::1"))
        self.assertFalse(is_private_or_reserved_host("issuer.bank.example"))
        for bad in (
            f"https://{ip(169, 254, 169, 254)}/latest/meta-data/",
            f"https://{ip(10, 0, 0, 1)}/.well-known/cxp-keys.json",
            f"https://{ip(192, 168, 1, 100)}/.well-known/cxp-keys.json",
            f"https://{ip(172, 16, 0, 5)}/.well-known/cxp-keys.json",
            f"https://{ip(127, 0, 0, 1)}/.well-known/cxp-keys.json",
            "https://[::1]/.well-known/cxp-keys.json",
            "http://issuer.example/.well-known/cxp-keys.json",
        ):
            with self.assertRaises(ValueError, msg=bad):
                fetch_discovery_document(bad)
        leaked = {
            "v": "1.0",
            "issuer": "https://issuer.example",
            "keys": [
                {
                    "kid": "leaked_1",
                    "alg": "ecdsa-p256",
                    "status": "active",
                    "public_keys": {"ecdsa-p256": {"format": "jwk", "d": "PRIVATE_SCALAR"}},
                }
            ],
        }
        with self.assertRaises(ValueError):
            validate_discovery_document(leaked)
        bad_status = {
            "v": "1.0",
            "issuer": "https://issuer.example",
            "keys": [{"kid": "bad_status", "status": "compromised_unknown"}],
        }
        with self.assertRaises(ValueError):
            validate_discovery_document(bad_status)
        with self.assertRaises(ValueError):
            validate_discovery_document(self.doc, "https://other.example")

    def test_webhook_discovery_active_grace_revoked(self) -> None:
        payload = {"event_id": "evt_v_001", "amount_cents": 95000, "currency": "USD"}
        inline = sign_payload(
            payload,
            self.active["privateKey"],
            timestamp="2026-12-08T12:00:00Z",
            max_header_bytes=8192,
        )
        r = verify_webhook_with_discovery(
            payload,
            headers=inline["headers"],
            discovery_document=self.doc,
            expected_issuer="https://issuer.bank.example",
            now="2026-12-08T12:01:00Z",
            max_clock_skew_seconds=300,
        )
        self.assertTrue(r["valid"], r)
        self.assertEqual(r["deliveryMode"], "inline")
        self.assertEqual(r["keyStatus"], "active")
        self.assertTrue(r["checks"]["ecdsaP256Valid"])
        self.assertTrue(r["checks"]["mlDsa65Valid"])

        grace = sign_payload(
            payload,
            self.grace["privateKey"],
            timestamp="2026-12-08T12:00:00Z",
            max_header_bytes=4096,
        )
        r_grace = verify_webhook_with_discovery(
            payload,
            headers=grace["headers"],
            receipt=grace["receipt"],
            discovery_document=self.doc,
            now="2026-12-09T00:00:00Z",
        )
        self.assertTrue(r_grace["valid"], r_grace)
        self.assertEqual(r_grace["deliveryMode"], "detached")
        self.assertEqual(r_grace["keyStatus"], "grace-period")
        self.assertTrue(r_grace["gracePeriod"])

        revoked = sign_payload(
            payload,
            self.revoked["privateKey"],
            timestamp="2026-12-08T12:00:00Z",
        )
        r_live = verify_webhook_with_discovery(
            payload,
            receipt=revoked["receipt"],
            discovery_document=self.doc,
            mode="live",
            now="2026-12-08T14:00:00Z",
        )
        self.assertFalse(r_live["valid"])
        self.assertEqual(r_live["epochReason"], "key_revoked")
        r_arch = verify_webhook_with_discovery(
            payload,
            receipt=revoked["receipt"],
            discovery_document=self.doc,
            mode="archival",
            now="2026-12-20T00:00:00Z",
        )
        self.assertTrue(r_arch["valid"], r_arch)
        self.assertEqual(r_arch["epochReason"], "historical_before_revocation")

    def test_ledger_discovery(self) -> None:
        entries = [
            {"seq": 0, "receipt_sha256": "aa" * 32},
            {"seq": 1, "receipt_sha256": "bb" * 32},
            {"seq": 2, "receipt_sha256": "cc" * 32},
            {"seq": 3, "receipt_sha256": "dd" * 32},
        ]
        tree2 = build_merkle_tree(entries[:2])
        tree4 = build_merkle_tree(entries)
        sth2 = sign_tree_head(
            self.active["privateKey"],
            ledger_id="bank_ledger_prod",
            tree_size=tree2["treeSize"],
            root_hash=tree2["rootHash"],
            timestamp="2026-12-08T11:00:00Z",
        )
        sth4 = sign_tree_head(
            self.active["privateKey"],
            ledger_id="bank_ledger_prod",
            tree_size=tree4["treeSize"],
            root_hash=tree4["rootHash"],
            timestamp="2026-12-08T12:00:00Z",
        )
        inc = generate_inclusion_proof(tree4, 2, "bank_ledger_prod")
        cons = generate_consistency_proof(tree4, 2, "bank_ledger_prod")
        res = verify_ledger_with_discovery(
            sth4,
            previous_sth=sth2,
            inclusion_proof=inc,
            leaf_entry=entries[2],
            consistency_proof=cons,
            discovery_document=self.doc,
            expected_issuer="https://issuer.bank.example",
            now="2026-12-08T12:05:00Z",
        )
        self.assertTrue(res["valid"], res)
        for key in (
            "discoveryValid",
            "epochValid",
            "sthValid",
            "inclusionValid",
            "consistencyValid",
        ):
            self.assertTrue(res["checks"][key], key)
        bad = verify_ledger_with_discovery(
            sth4,
            inclusion_proof=inc,
            leaf_entry={"seq": 2, "receipt_sha256": "ff" * 32},
            discovery_document=self.doc,
            now="2026-12-08T12:05:00Z",
        )
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["checks"]["inclusionValid"])

    def test_fetch_discovery_and_cli(self) -> None:
        doc_bytes = json.dumps(self.doc).encode("utf-8")

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.well-known/cxp-keys.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/cxp-keys+json")
                    self.send_header("Content-Length", str(len(doc_bytes)))
                    self.end_headers()
                    self.wfile.write(doc_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            url = f"http://127.0.0.1:{port}/.well-known/cxp-keys.json"
            fetched = fetch_discovery_document(
                url,
                expected_issuer="https://issuer.bank.example",
                allow_http_localhost=True,
            )
            self.assertEqual(fetched["issuer"], "https://issuer.bank.example")

            payload = {"event_id": "evt_cli_1", "amount_cents": 12345, "currency": "USD"}
            signed = sign_payload(
                payload,
                self.active["privateKey"],
                timestamp="2026-12-08T12:00:00Z",
            )
            with tempfile.TemporaryDirectory() as tmp:
                payload_path = os.path.join(tmp, "payload.json")
                receipt_path = os.path.join(tmp, "receipt.json")
                headers_path = os.path.join(tmp, "headers.json")
                with open(payload_path, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)
                with open(receipt_path, "w", encoding="utf-8") as fh:
                    json.dump(signed["receipt"], fh)
                with open(headers_path, "w", encoding="utf-8") as fh:
                    json.dump(signed["headers"], fh)
                root = str(Path(__file__).resolve().parents[1])
                env = {**os.environ, "PYTHONPATH": root}
                cmd = [
                    sys.executable,
                    "-m",
                    "cxp_gate",
                    "webhook",
                    "--payload",
                    payload_path,
                    "--headers",
                    headers_path,
                    "--receipt",
                    receipt_path,
                    "--keys-url",
                    url,
                    "--issuer",
                    "https://issuer.bank.example",
                    "--now",
                    "2026-12-08T12:02:00Z",
                    "--allow-http-localhost",
                ]
                ok = subprocess.run(cmd, capture_output=True, text=True, cwd=root, env=env)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                parsed = json.loads(ok.stdout)
                self.assertTrue(parsed["valid"])
                self.assertEqual(parsed["deliveryMode"], "detached")

                with open(payload_path, "w", encoding="utf-8") as fh:
                    json.dump({**payload, "amount_cents": 999999}, fh)
                bad = subprocess.run(cmd, capture_output=True, text=True, cwd=root, env=env)
                self.assertEqual(bad.returncode, 1)
                parsed_bad = json.loads(bad.stdout)
                self.assertFalse(parsed_bad["valid"])
        finally:
            server.shutdown()
            server.server_close()

    def test_adversarial_legacy_ssrf_epoch_live_and_strict_json(self) -> None:
        ip = lambda *octets: ".".join(str(o) for o in octets)
        decimal = str((127 << 24) | 1)
        hex_host = "0x" + format((127 << 24) | 1, "x")
        octal_host = "0" + format(127, "o") + ".0.0.1"
        short_host = ".".join(str(x) for x in (127, 1))
        for host in (
            decimal,
            hex_host,
            octal_host,
            short_host,
            "::ffff:" + ip(127, 0, 0, 1),
            "64:ff9b::" + format(127, "x") + "00:1",
            "2002:" + format(127, "x") + "00:1::",
            "[::1]",
            "LOCALHOST.",
        ):
            self.assertTrue(is_private_or_reserved_host(host), host)
            with self.assertRaises(ValueError, msg=host):
                fetch_discovery_document(f"https://{host}/.well-known/cxp-keys.json")

        base = {
            "kid": "k1",
            "alg": "ecdsa-p256",
            "status": "active",
            "not_before": "2026-06-01T00:00:00Z",
            "not_after": "2026-12-01T00:00:00Z",
            "public_keys": {},
        }
        unknown = evaluate_discovery_key_epoch(
            {**base, "status": "pending"},
            signature_ts="2026-07-01T00:00:00Z",
            now="2026-07-01T00:00:00Z",
            mode="live",
        )
        self.assertFalse(unknown["accepted"])
        self.assertEqual(unknown["reason"], "unknown_key_status")

        future = evaluate_discovery_key_epoch(
            base,
            signature_ts="2026-07-01T00:00:00Z",
            now="2026-05-01T00:00:00Z",
            mode="live",
        )
        self.assertFalse(future["accepted"])
        self.assertEqual(future["reason"], "key_not_yet_valid")

        # Discovery JSON with duplicate keys must be rejected strictly.
        dup_doc = (
            '{"v":"1.0","v":"1.0","issuer":"https://issuer.example","keys":[]}'
        ).encode("utf-8")

        class DupHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/cxp-keys+json")
                self.send_header("Content-Length", str(len(dup_doc)))
                self.end_headers()
                self.wfile.write(dup_doc)

            def log_message(self, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), DupHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                fetch_discovery_document(
                    f"http://127.0.0.1:{port}/.well-known/cxp-keys.json",
                    allow_http_localhost=True,
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_rejects_invalid_mode(self) -> None:
        root = str(Path(__file__).resolve().parents[1])
        env = {**os.environ, "PYTHONPATH": root}
        cmd = [
            sys.executable,
            "-m",
            "cxp_gate",
            "stdio",
            "--mode",
            "bogus",
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=root, env=env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid choice", res.stderr)

        ledger_cmd = [
            sys.executable,
            "-m",
            "cxp_gate",
            "webhook",
            "--payload",
            "x.json",
            "--mode",
            "bogus",
        ]
        bad = subprocess.run(ledger_cmd, capture_output=True, text=True, cwd=root, env=env)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("invalid choice", bad.stderr)


if __name__ == "__main__":
    unittest.main()
