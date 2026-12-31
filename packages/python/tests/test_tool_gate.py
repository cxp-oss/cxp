"""Gate-00 tool-call decision parity and store tests for cxp_gate.tool_gate."""

from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate.tool_gate import (  # noqa: E402
    GateConfigError,
    GateInputError,
    InMemoryToolGateStore,
    StrictJsonError,
    canonical_digest,
    evaluate_tool_gate,
    evaluate_tool_gate_async,
    parse_gate_config,
    parse_strict_json,
    validate_view,
)

CONFIG = '{"constraint_set":{"id":"cxp-gate-1","version":"1"},"max_age":{"breakers":10,"key":10,"replay":10,"revocation":10,"velocity":10},"reservation_ttl":30,"side_effect_tools":["refund"],"trusted_issuers":["https://auth.example"]}'
CALL = '{"arguments":{"amount":50,"currency":"USD","reason":"customer"},"audience":"https://api.example","caller":"agent:1","tool":"refund"}'
VIEW = '{"audience":"https://api.example","call_digest":"f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201","caller":"agent:1","constraints":[{"constraint_type":"exact","path":"arguments.currency","value":"USD"},{"constraint_type":"exact","path":"arguments.reason","value":"customer"},{"constraint_type":"range","max":100,"min":0,"path":"arguments.amount"}],"issuer":"https://auth.example","key_refs":[{"epoch":3,"kid":"k1"}],"limits":[{"id":"call-60","kind":"calls","limit":10,"window_seconds":60},{"extractor":"arguments.amount","id":"spend-300","kind":"spend","limit":500,"unit":"USD","unit_extractor":"arguments.currency","window_seconds":300}],"proof":{"id":"proof-1"},"tools":["refund"],"valid_from":"2026-12-16T00:00:00Z","valid_until":"2026-12-18T00:00:00Z","version":0}'
CONTRACT = '{"allowed_paths":["arguments.amount","arguments.currency","arguments.reason"],"constraint_set":{"id":"cxp-gate-1","version":"1"},"contract_id":"refund-v1","extractors":[{"path":"arguments.amount","type":"number"},{"path":"arguments.currency","type":"string"},{"path":"arguments.reason","type":"string"}],"tool":"refund","version":0}'
SNAPSHOT = '{"breakers":{"as_of":"2026-12-17T00:00:00Z","complete":true,"entries":[]},"key":{"as_of":"2026-12-17T00:00:00Z","entries":[{"epoch":3,"kid":"k1","not_after":"2027-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z","status":"active"}]},"observed_at":"2026-12-17T00:00:00Z","replay":{"as_of":"2026-12-17T00:00:00Z","complete":true,"proof_id":"proof-1","status":"unseen"},"revocation":{"as_of":"2026-12-17T00:00:00Z","authorization_status":"valid","complete":true},"snapshot_id":"s1","velocity":{"as_of":"2026-12-17T00:00:00Z","store_id":"v1","windows":[{"committed":2,"id":"call-60","kind":"calls","reserved":0},{"committed":150,"id":"spend-300","kind":"spend","reserved":0}]},"version":0}'
NOW = "2026-12-17T00:00:00Z"


def text(value):
    return json.dumps(value, separators=(",", ":"))


def base_kwargs(store=None):
    return {
        "call": CALL,
        "view": VIEW,
        "contract": CONTRACT,
        "snapshot": SNAPSHOT,
        "config": CONFIG,
        "evaluation_time": NOW,
        "store": store if store is not None else InMemoryToolGateStore(),
    }


class ToolGateDecisionTests(unittest.TestCase):
    def test_kat01_allows_commits_and_replays(self):
        store = InMemoryToolGateStore()
        self.assertEqual(
            canonical_digest(parse_strict_json(CALL)),
            "f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201",
        )
        self.assertEqual(
            canonical_digest(parse_strict_json(VIEW)),
            "819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348",
        )
        r = evaluate_tool_gate(**base_kwargs(store))
        self.assertEqual(r["decision"], "allow")
        self.assertEqual(r["reason_code"], "allowed")
        self.assertEqual(r["receipt"]["action_taken"], "forwarded")
        self.assertEqual(r["receipt"]["view_sha256"], "819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348")
        self.assertEqual(r["receipt"]["contract_id"], "refund-v1")
        self.assertEqual(r["receipt"]["reservation"]["state"], "committed")
        self.assertEqual(len(r["receipt"]["checks"]), 11)
        self.assertTrue(all(c["result"] == "pass" for c in r["receipt"]["checks"]))

        replay = evaluate_tool_gate(**base_kwargs(store))
        self.assertEqual(replay["decision"], "deny")
        self.assertEqual(replay["reason_code"], "proof_replayed")
        self.assertEqual(replay["receipt"]["checks"][10]["reason_code"], "proof_replayed")

    def test_decision_vectors_match_js_parity(self):
        def run(mut_s=None, mut_v=None, mut_c=None):
            snap = json.loads(SNAPSHOT)
            view = json.loads(VIEW)
            contract = json.loads(CONTRACT)
            if mut_s:
                mut_s(snap)
            if mut_v:
                mut_v(view)
            if mut_c:
                mut_c(contract)
            kwargs = base_kwargs()
            kwargs["snapshot"] = text(snap)
            kwargs["view"] = text(view)
            kwargs["contract"] = text(contract)
            return evaluate_tool_gate(**kwargs)

        cases = [
            ("KAT-03 revoked", lambda s: s["key"]["entries"][0].update(status="revoked"), None, "key_revoked", 6),
            ("KAT-04 breaker", lambda s: s["breakers"].update(entries=[{"scope": "tool", "target": "refund", "active": True, "effective_at": "2026-12-16T23:59:00Z"}]), None, "circuit_breaker_active", 7),
            ("KAT-05 spend", lambda s: s["velocity"]["windows"][1].update(committed=480), None, "spend_limit_exceeded", 10),
            ("KAT-11 grace", lambda s: s["key"]["entries"][0].update(status="grace", grace_until="2026-12-17T00:01:00Z"), None, "allowed", 0),
            ("KAT-14 epoch", lambda s: s["key"]["entries"][0].update(epoch=4), None, "key_epoch_mismatch", 6),
            ("KAT-29 seen", lambda s: s["replay"].update(status="seen"), None, "proof_replayed", 8),
            ("KAT-06 constraint", None, lambda v: v["constraints"][1].update(constraint_type="regex"), "unknown_constraint_type", 9),
            ("KAT-15 expired", None, lambda v: v.update(valid_until=NOW), "authorization_expired", 3),
            ("KAT-20 digest", None, lambda v: v.update(call_digest="0" * 64), "call_binding_mismatch", 3),
            ("KAT-49 issuer", None, lambda v: v.update(issuer="https://untrusted.example"), "authorization_issuer_untrusted", 3),
        ]
        for name, ms, mv, reason, failed in cases:
            r = run(ms, mv)
            self.assertEqual(r["reason_code"], reason, name)
            if failed == 0:
                self.assertEqual(r["decision"], "allow", name)
            else:
                self.assertEqual(r["decision"], "deny", name)
                self.assertEqual(r["receipt"]["checks"][failed - 1]["result"], "fail", name)

    def test_view_none_and_invalid_inputs_fail_closed(self):
        kwargs = base_kwargs()
        kwargs["view"] = None
        r = evaluate_tool_gate(**kwargs)
        self.assertEqual(r["reason_code"], "authorization_view_invalid")
        self.assertEqual(r["receipt"]["checks"][1]["result"], "fail")

        bad_call = dict(base_kwargs())
        bad_call["call"] = '{"arguments":{},"audience":"a","caller":"c","tool":"refund","tool":"refund"}'
        r2 = evaluate_tool_gate(**bad_call)
        self.assertEqual(r2["reason_code"], "call_malformed")

        with self.assertRaises(GateInputError):
            evaluate_tool_gate(**{**base_kwargs(), "evaluation_time": "not-a-time"})
        with self.assertRaises(GateInputError):
            evaluate_tool_gate(**{**base_kwargs(), "disposition": "bogus"})
        with self.assertRaises(GateConfigError):
            parse_gate_config('{"trusted_issuers":[]}')


class ToolGateStoreTests(unittest.TestCase):
    def req(self, at, requested, create, committed=0, reserved=0, ttl=30, lid="call-60"):
        return {
            "evaluation_time": at,
            "reservation_ttl": ttl,
            "create_reservation": create,
            "limits": [
                {
                    "id": lid,
                    "kind": "calls",
                    "limit": 2,
                    "requested_amount": requested,
                    "window_seconds": 60,
                    "committed": committed,
                    "reserved": reserved,
                }
            ],
        }

    def test_in_memory_store_reserve_release_commit_and_proof(self):
        store = InMemoryToolGateStore()
        t0 = "2026-12-17T00:00:00Z"
        r1 = store.check_and_reserve(self.req(t0, 1, True))
        self.assertEqual(r1["outcome"], "available")
        rid1 = r1["reservation_id"]
        self.assertEqual(
            store.check_and_reserve(self.req(t0, 2, False)),
            {"outcome": "exhausted", "limit_ids": ["call-60"]},
        )
        self.assertEqual(store.release_reservation(rid1, t0), {"confirmed": True})
        self.assertEqual(store.release_reservation(rid1, t0), {"confirmed": False})
        r2 = store.check_and_reserve(self.req(t0, 2, True))
        self.assertEqual(r2["outcome"], "available")
        store.commit_reservation(r2["reservation_id"], t0)
        self.assertEqual(
            store.check_and_reserve(self.req(t0, 1, False)),
            {"outcome": "exhausted", "limit_ids": ["call-60"]},
        )
        self.assertEqual(store.mark_proof("proof-1", t0), {"outcome": "marked"})
        self.assertEqual(store.mark_proof("proof-1", t0), {"outcome": "already_consumed"})

    def test_async_store_evaluator_matches_sync_path(self):
        inner = InMemoryToolGateStore()

        class AsyncStore:
            async def check_and_reserve(self, request):
                return inner.check_and_reserve(request)

            async def release_reservation(self, rid, at):
                return inner.release_reservation(rid, at)

            async def commit_reservation(self, rid, at):
                return inner.commit_reservation(rid, at)

            async def mark_proof(self, pid, at):
                return inner.mark_proof(pid, at)

        async def run():
            store = AsyncStore()
            kwargs = base_kwargs(store)
            first = await evaluate_tool_gate_async(**kwargs)
            second = await evaluate_tool_gate_async(**kwargs)
            return first, second

        first, second = asyncio.run(run())
        self.assertEqual(first["decision"], "allow")
        self.assertEqual(first["receipt"]["reservation"]["state"], "committed")
        self.assertEqual(second["decision"], "deny")
        self.assertEqual(second["reason_code"], "proof_replayed")


class StrictJsonTests(unittest.TestCase):
    def test_rejects_bom_duplicates_leading_zero_and_trailing(self):
        for bad in ("\ufeff{}", '{"a":1,"a":2}', '{"a":01}', '{"a":1} trailing', '{"a":NaN}', '{"a":1.0e999}'):
            with self.assertRaises(StrictJsonError):
                parse_strict_json(bad)
        self.assertEqual(parse_strict_json('{"a":50.0,"b":[true,null]}'), {"a": 50, "b": [True, None]})
        self.assertIsNone(validate_view(parse_strict_json('{"version":0}')))


if __name__ == "__main__":
    unittest.main()
