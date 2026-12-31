"""Shared gate-00 conformance fixture tests for cxp_gate.tool_gate."""

from __future__ import annotations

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
    canonical_digest,
    evaluate_tool_gate,
    parse_strict_json,
)

FIXTURE_DIR = ROOT / "specs" / "conformance" / "gate-00"
BASE = json.loads((FIXTURE_DIR / "base.json").read_text(encoding="utf-8"))


def text(value):
    return json.dumps(value, separators=(",", ":"))


def clone_docs():
    return {
        "call": json.loads(BASE["call"]),
        "view": json.loads(BASE["view"]),
        "contract": json.loads(BASE["contract"]),
        "snapshot": json.loads(BASE["snapshot"]),
    }


def apply_mutations(docs, mutations):
    for m in mutations or []:
        if m["op"] == "sync_call_digest":
            docs["view"]["call_digest"] = canonical_digest(docs["call"])
            continue
        root = docs[m["target"]]
        path = m.get("path") or []
        parent = root
        for seg in path[:-1]:
            parent = parent[seg]
        leaf = path[-1]
        op = m["op"]
        if op == "set":
            parent[leaf] = json.loads(json.dumps(m["value"]))
        elif op == "delete":
            del parent[leaf]
        elif op == "push":
            parent[leaf].append(json.loads(json.dumps(m["value"])))
        elif op == "pop":
            parent[leaf].pop()
        elif op == "filter":
            parent[leaf] = [x for x in parent[leaf] if x.get(m["key"]) != m["equals"]]
        else:
            raise ValueError(f"unknown mutation op: {op}")


def resolve_value(value, docs):
    if value is None:
        return None
    if isinstance(value, dict) and "ref" in value:
        return text(docs[value["ref"]])
    return value


INPUT_MAP = {
    "call": "call",
    "view": "view",
    "contract": "contract",
    "snapshot": "snapshot",
    "config": "config",
    "evaluation_time": "evaluation_time",
    "disposition": "disposition",
    "caller_view": "caller_view",
    "caller_snapshot": "caller_snapshot",
}


def build_kwargs(docs, overrides):
    kwargs = {
        "call": text(docs["call"]),
        "view": text(docs["view"]),
        "contract": text(docs["contract"]),
        "snapshot": text(docs["snapshot"]),
        "config": BASE["config"],
        "evaluation_time": BASE["now"],
        "disposition": "enforce",
    }
    for key, value in (overrides or {}).items():
        if key not in INPUT_MAP:
            raise ValueError(f"unknown input override: {key}")
        kwargs[INPUT_MAP[key]] = resolve_value(value, docs)
    return kwargs


class FakeStore:
    def __init__(self, spec=None):
        spec = spec or {}
        self.reserve = spec.get("reserve")
        self.release_result = spec.get("release_confirmed", True)
        self.mark = spec.get("mark")
        self.released = []
        self.reserve_calls = 0
        self.mark_calls = 0

    def check_and_reserve(self, request):
        self.reserve_calls += 1
        if self.reserve is not None:
            return self.reserve
        return {"outcome": "available", "reservation_id": "res-1"}

    def release_reservation(self, rid, at):
        self.released.append(rid)
        return {"confirmed": self.release_result}

    def commit_reservation(self, rid, at):
        return None

    def mark_proof(self, pid, at):
        self.mark_calls += 1
        if self.mark is not None:
            return self.mark
        return {"outcome": "marked"}


def make_store(spec):
    if spec and spec.get("kind") == "fake":
        return FakeStore(spec)
    return InMemoryToolGateStore()


def build_expected_checks(failed):
    return [
        "pass" if n < failed else "fail" if n == failed else "not_run"
        for n in range(1, 12)
    ]


class ToolGateConformanceTests(unittest.TestCase):
    def assert_expected(self, result, expected, docs, store):
        if "decision" in expected:
            self.assertEqual(result["decision"], expected["decision"])
        if "reason_code" in expected:
            self.assertEqual(result["reason_code"], expected["reason_code"])
        receipt = result["receipt"]
        if "action_taken" in expected:
            self.assertEqual(receipt["action_taken"], expected["action_taken"])
        if "dispatch" in expected:
            self.assertEqual(result["dispatch"], expected["dispatch"])
        if "view_sha256" in expected:
            self.assertEqual(receipt["view_sha256"], expected["view_sha256"])
        if "contract_id" in expected:
            self.assertEqual(receipt["contract_id"], expected["contract_id"])
        if "call_binding" in expected:
            self.assertEqual(receipt["call_binding"], expected["call_binding"])
        if "reservation_state" in expected:
            state = expected["reservation_state"]
            if state is None:
                self.assertIsNone(receipt["reservation"])
            else:
                self.assertEqual(receipt["reservation"]["state"], state)
        if "failed_step" in expected:
            failed = expected["failed_step"]
            self.assertEqual(
                [c["result"] for c in receipt["checks"]],
                build_expected_checks(failed),
            )
            self.assertEqual(
                receipt["checks"][failed - 1]["reason_code"],
                expected["reason_code"],
            )
        if expected.get("all_checks_pass"):
            self.assertEqual(len(receipt["checks"]), 11)
            self.assertTrue(
                all(
                    c["result"] == "pass" and c["reason_code"] is None
                    for c in receipt["checks"]
                )
            )
        if expected.get("state_matches_snapshot"):
            self.assertEqual(receipt["state"], parse_strict_json(text(docs["snapshot"])))
        if expected.get("state_null"):
            self.assertIsNone(receipt["state"])
        if "store" in expected:
            self.assertIsInstance(store, FakeStore)
            stats = expected["store"]
            if "reserve_calls" in stats:
                self.assertEqual(store.reserve_calls, stats["reserve_calls"])
            if "mark_calls" in stats:
                self.assertEqual(store.mark_calls, stats["mark_calls"])
            if "released" in stats:
                self.assertEqual(store.released, stats["released"])

    def run_step(self, step, store):
        docs = clone_docs()
        apply_mutations(docs, step.get("mutations"))
        kwargs = build_kwargs(docs, step.get("input"))
        kwargs["store"] = store
        expected = step["expected"]
        if "dispatch" in step:
            outcome = step["dispatch"]
            kwargs["dispatch"] = lambda out=outcome: out
        if expected.get("expect_error"):
            with self.assertRaises((GateConfigError, GateInputError)):
                evaluate_tool_gate(**kwargs)
            return
        result = evaluate_tool_gate(**kwargs)
        self.assert_expected(result, expected, docs, store)

    def test_shared_gate00_fixtures(self):
        files = sorted(
            p for p in FIXTURE_DIR.glob("*.json") if p.name != "base.json"
        )
        self.assertGreaterEqual(len(files), 5)
        for path in files:
            doc = json.loads(path.read_text(encoding="utf-8"))
            for vector in doc["vectors"]:
                store = make_store(vector.get("store"))
                for step in vector.get("steps") or [vector]:
                    with self.subTest(file=path.name, vector=vector["id"]):
                        self.run_step(step, store)


if __name__ == "__main__":
    unittest.main()
