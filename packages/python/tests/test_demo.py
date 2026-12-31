from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


class DemoCommandTests(unittest.TestCase):
    def _run_cli(self, args: list[str], env_extra: dict[str, str] | None = None):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "packages" / "python")
        env.pop("CXP_DEBUG", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-m", "cxp_gate", *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def test_demo_ndjson_allow_deny_verify_and_clean_output(self) -> None:
        res = self._run_cli(["demo", "--fast", "--no-color", "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("[cxp] ML-DSA", res.stdout)
        self.assertNotIn("[cxp] ML-DSA", res.stderr)
        records = [json.loads(line) for line in res.stdout.strip().splitlines()]
        self.assertEqual(records[0]["type"], "header")
        self.assertEqual(records[0]["pq"], "compliance")
        self.assertEqual(records[0]["algorithm"], "hybrid-ecdsa-p256-mldsa65")

        calls = [r for r in records if r["type"] == "call"]
        self.assertEqual(len(calls), 3)
        allowed = next(c for c in calls if c["act"] == 1)
        self.assertEqual(allowed["tool"], "run_sql")
        self.assertEqual(allowed["decision"], "ALLOW")
        self.assertTrue(allowed["handler_executed"])
        self.assertTrue(allowed["receipt_sha256"])
        self.assertIsInstance(allowed["receipt"], dict)

        denied = [c for c in calls if c["act"] == 2]
        self.assertEqual(len(denied), 2)
        refund = next(c for c in denied if c["tool"] == "refund")
        self.assertEqual(refund["decision"], "DENY")
        self.assertEqual(refund["reason"], "amount_cap_exceeded")
        self.assertFalse(refund["handler_executed"])
        sql = next(c for c in denied if c["tool"] == "run_sql")
        self.assertEqual(sql["decision"], "DENY")
        self.assertEqual(sql["reason"], "policy_predicate_failed:sql:not_regex")
        self.assertFalse(sql["handler_executed"])

        verifies = {r["label"]: r for r in records if r["type"] == "verify"}
        self.assertTrue(verifies["allow_receipt"]["valid"])
        self.assertTrue(verifies["deny_receipt"]["valid"])
        self.assertFalse(verifies["tampered_receipt"]["valid"])
        summary = next(r for r in records if r["type"] == "summary")
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["verified"])
        self.assertTrue(summary["tamper_rejected"])

    def test_demo_human_output_and_invalid_pq(self) -> None:
        res = self._run_cli(["demo", "--fast", "--no-color"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[1/3] Legitimate agent call", res.stdout)
        self.assertIn("[2/3] Prompt-injection attack", res.stdout)
        self.assertIn("[3/3] Offline cryptographic verification", res.stdout)
        self.assertNotIn("[cxp] ML-DSA", res.stdout + res.stderr)

        bad = self._run_cli(["demo", "--fast", "--no-color", "--pq", "classical"])
        self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
