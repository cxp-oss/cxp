"""CXP gate-00 Execution-Time Gate Decisions (draft-chambers-agent-tool-gate-00).

Zero third-party dependencies. SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Callable, Generator

from .canonicalize import canonicalize

MAX_JSON_DEPTH = 128
MAX_SAFE_INT = 9007199254740991

TIMESTAMP_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z\Z")
LH64_RE = re.compile(r"^[0-9a-f]{64}\Z")
NUMBER_RE = re.compile(r"^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?\Z")
FORBIDDEN_SEGMENTS = frozenset({"__proto__", "constructor", "prototype"})
EXTRACTOR_TYPES = frozenset({"string", "number", "boolean"})
VIEW_REQUIRED = (
    "version", "issuer", "caller", "audience", "valid_from", "valid_until",
    "key_refs", "tools", "constraints", "limits", "call_digest", "proof",
)
TOP_LEVEL_REQUIRED = (
    "version", "snapshot_id", "observed_at", "key", "revocation", "breakers", "velocity",
)
TOP_LEVEL_OPTIONAL = ("replay",)


class StrictJsonError(ValueError):
    pass


class GateConfigError(ValueError):
    pass


class GateInputError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON parsing (draft §4)
# ---------------------------------------------------------------------------

def _canonical_decimal(token: str) -> str | None:
    m = NUMBER_RE.match(token)
    if not m:
        return None
    sign = "-" if m.group(1) == "-" else ""
    int_part = m.group(2)
    frac_part = m.group(3) or ""
    exp_raw = m.group(4)
    exp = int(exp_raw) if exp_raw is not None else 0
    if abs(exp) > MAX_SAFE_INT:
        return None
    digits = (int_part + frac_part).lstrip("0")
    exp -= len(frac_part)
    if not digits:
        return "0"
    trimmed = digits.rstrip("0")
    exp += len(digits) - len(trimmed)
    digits = trimmed
    return f"{sign}{digits}e{exp}"


def _number_token_admissible(token: str) -> bool:
    try:
        parsed = float(token)
    except ValueError:
        return False
    if not math.isfinite(parsed):
        return False
    if parsed == 0:
        return _canonical_decimal(token) == "0"
    a = _canonical_decimal(token)
    if a is None:
        return False
    # Emulate ES Number.prototype.toString for the admissible-value check.
    if parsed.is_integer() and abs(parsed) < 1e21:
        b_token = str(int(parsed))
    else:
        b_token = repr(parsed).replace("e+0", "e+").replace("e-0", "e-")
    b = _canonical_decimal(b_token)
    return b is not None and a == b


def _input_to_string(value: str | bytes | bytearray) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if raw.startswith(b"\xef\xbb\xbf"):
            raise StrictJsonError("UTF-8 BOM rejected")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError("invalid UTF-8") from exc
    elif isinstance(value, str):
        text = value
    else:
        raise StrictJsonError("expected string or bytes")
    if text.startswith("\ufeff"):
        raise StrictJsonError("BOM rejected")
    return text


class _StrictParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.n = len(text)

    def fail(self, msg: str) -> None:
        raise StrictJsonError(msg)

    def ws(self) -> None:
        while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\n", "\r"):
            self.pos += 1

    def parse_string(self) -> str:
        if self.pos >= self.n or self.text[self.pos] != '"':
            self.fail("expected string")
        self.pos += 1
        out: list[str] = []
        while self.pos < self.n:
            c = self.text[self.pos]
            if c == '"':
                self.pos += 1
                return "".join(out)
            if ord(c) < 0x20:
                self.fail("unescaped control character")
            if c == "\\":
                self.pos += 1
                if self.pos >= self.n:
                    self.fail("unterminated escape")
                e = self.text[self.pos]
                self.pos += 1
                if e == '"':
                    out.append('"')
                elif e == "\\":
                    out.append("\\")
                elif e == "/":
                    out.append("/")
                elif e == "b":
                    out.append("\b")
                elif e == "f":
                    out.append("\f")
                elif e == "n":
                    out.append("\n")
                elif e == "r":
                    out.append("\r")
                elif e == "t":
                    out.append("\t")
                elif e == "u":
                    hex4 = self.text[self.pos:self.pos + 4]
                    if len(hex4) != 4 or not re.match(r"^[0-9a-fA-F]{4}\Z", hex4):
                        self.fail("invalid unicode escape")
                    code = int(hex4, 16)
                    self.pos += 4
                    if 0xD800 <= code <= 0xDBFF:
                        if self.text[self.pos:self.pos + 2] != "\\u":
                            self.fail("lone high surrogate")
                        low_hex = self.text[self.pos + 2:self.pos + 6]
                        if len(low_hex) != 4 or not re.match(r"^[0-9a-fA-F]{4}\Z", low_hex):
                            self.fail("lone high surrogate")
                        low = int(low_hex, 16)
                        if not (0xDC00 <= low <= 0xDFFF):
                            self.fail("lone high surrogate")
                        self.pos += 6
                        out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                    elif 0xDC00 <= code <= 0xDFFF:
                        self.fail("lone low surrogate")
                    else:
                        out.append(chr(code))
                else:
                    self.fail("invalid escape")
                continue
            if 0xD800 <= ord(c) <= 0xDFFF:
                self.fail("lone surrogate")
            out.append(c)
            self.pos += 1
        self.fail("unterminated string")

    def parse_number(self) -> int | float:
        start = self.pos
        if self.pos < self.n and self.text[self.pos] == "-":
            self.pos += 1
        if self.pos >= self.n:
            self.fail("invalid number")
        if self.text[self.pos] == "0":
            self.pos += 1
            if self.pos < self.n and "0" <= self.text[self.pos] <= "9":
                self.fail("leading zero")
        elif "1" <= self.text[self.pos] <= "9":
            while self.pos < self.n and "0" <= self.text[self.pos] <= "9":
                self.pos += 1
        else:
            self.fail("invalid number")
        if self.pos < self.n and self.text[self.pos] == ".":
            self.pos += 1
            if not (self.pos < self.n and "0" <= self.text[self.pos] <= "9"):
                self.fail("invalid fraction")
            while self.pos < self.n and "0" <= self.text[self.pos] <= "9":
                self.pos += 1
        if self.pos < self.n and self.text[self.pos] in ("e", "E"):
            self.pos += 1
            if self.pos < self.n and self.text[self.pos] in ("+", "-"):
                self.pos += 1
            if not (self.pos < self.n and "0" <= self.text[self.pos] <= "9"):
                self.fail("invalid exponent")
            while self.pos < self.n and "0" <= self.text[self.pos] <= "9":
                self.pos += 1
        token = self.text[start:self.pos]
        if not _number_token_admissible(token):
            self.fail("inadmissible number")
        parsed = float(token)
        if parsed == 0:
            return 0
        if parsed.is_integer() and abs(parsed) <= MAX_SAFE_INT:
            return int(parsed)
        return parsed

    def parse_value(self, depth: int) -> Any:
        if depth > MAX_JSON_DEPTH:
            self.fail("nesting depth exceeded")
        self.ws()
        if self.pos >= self.n:
            self.fail("unexpected end")
        c = self.text[self.pos]
        if c == "{":
            self.pos += 1
            self.ws()
            obj: dict[str, Any] = {}
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return obj
            while True:
                self.ws()
                key = self.parse_string()
                if key in obj:
                    self.fail("duplicate member name")
                self.ws()
                if self.pos >= self.n or self.text[self.pos] != ":":
                    self.fail("expected ':'")
                self.pos += 1
                obj[key] = self.parse_value(depth + 1)
                self.ws()
                if self.pos < self.n and self.text[self.pos] == ",":
                    self.pos += 1
                    continue
                if self.pos < self.n and self.text[self.pos] == "}":
                    self.pos += 1
                    return obj
                self.fail("expected ',' or '}'")
        if c == "[":
            self.pos += 1
            self.ws()
            arr: list[Any] = []
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return arr
            while True:
                arr.append(self.parse_value(depth + 1))
                self.ws()
                if self.pos < self.n and self.text[self.pos] == ",":
                    self.pos += 1
                    continue
                if self.pos < self.n and self.text[self.pos] == "]":
                    self.pos += 1
                    return arr
                self.fail("expected ',' or ']'")
        if c == '"':
            return self.parse_string()
        if self.text.startswith("true", self.pos):
            self.pos += 4
            return True
        if self.text.startswith("false", self.pos):
            self.pos += 5
            return False
        if self.text.startswith("null", self.pos):
            self.pos += 4
            return None
        return self.parse_number()


def parse_strict_json(value: str | bytes | bytearray) -> Any:
    text = _input_to_string(value)
    parser = _StrictParser(text)
    parsed = parser.parse_value(0)
    parser.ws()
    if parser.pos != parser.n:
        raise StrictJsonError("trailing content")
    try:
        canonicalize(parsed)
    except (ValueError, TypeError) as exc:
        raise StrictJsonError("uncanonicalizable value") from exc
    return parsed


def sha256_hex_utf8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_digest(value: Any) -> str:
    return sha256_hex_utf8(canonicalize(value))


def _is_plain_object(v: Any) -> bool:
    return isinstance(v, dict)


def _has_exact_keys(obj: dict[str, Any], required: tuple[str, ...], optional: tuple[str, ...] = ()) -> bool:
    for k in required:
        if k not in obj:
            return False
    for k in obj:
        if k not in required and k not in optional:
            return False
    return True


def _is_non_empty_string(v: Any) -> bool:
    return isinstance(v, str) and len(v) > 0


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_safe_integer(v: Any) -> bool:
    if not _is_number(v):
        return False
    if isinstance(v, float) and not v.is_integer():
        return False
    return abs(v) <= MAX_SAFE_INT


def _parse_timestamp_ms(v: Any) -> int | None:
    if not isinstance(v, str):
        return None
    m = TIMESTAMP_RE.match(v)
    if not m:
        return None
    year, month, day, hour, minute, second, frac = m.groups()
    try:
        dt = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc
        )
    except ValueError:
        return None
    ms = int(dt.timestamp() * 1000)
    if frac:
        ms += int((frac + "000")[:3])
    return ms


def _is_arguments_path(v: Any) -> bool:
    return isinstance(v, str) and (v == "arguments" or v.startswith("arguments."))


def _path_has_forbidden_segment(path: str) -> bool:
    return any(seg in FORBIDDEN_SEGMENTS for seg in path.split("."))


# ---------------------------------------------------------------------------
# Gate configuration (draft §9)
# ---------------------------------------------------------------------------

def parse_gate_config(value: str | bytes | bytearray) -> dict[str, Any]:
    try:
        parsed = parse_strict_json(value)
    except StrictJsonError as exc:
        raise GateConfigError(f"invalid gate configuration: {exc}") from exc
    if not _is_plain_object(parsed):
        raise GateConfigError("configuration must be an object")
    if not _has_exact_keys(
        parsed,
        ("trusted_issuers", "max_age", "constraint_set", "reservation_ttl", "side_effect_tools"),
    ):
        raise GateConfigError("configuration closed-schema violation")
    ti = parsed["trusted_issuers"]
    if not isinstance(ti, list) or not ti or not all(_is_non_empty_string(x) for x in ti) or len(set(ti)) != len(ti):
        raise GateConfigError("trusted_issuers must be a non-empty array of distinct non-empty strings")
    ma = parsed["max_age"]
    if not _is_plain_object(ma) or not _has_exact_keys(ma, ("key", "revocation", "breakers", "replay", "velocity")):
        raise GateConfigError("max_age invalid")
    for k in ("key", "revocation", "breakers", "replay", "velocity"):
        v = ma.get(k)
        if not _is_safe_integer(v) or v < 0:
            raise GateConfigError("max_age values must be non-negative integers")
    cs = parsed["constraint_set"]
    if (
        not _is_plain_object(cs)
        or not _has_exact_keys(cs, ("id", "version"))
        or cs.get("id") != "cxp-gate-1"
        or cs.get("version") != "1"
    ):
        raise GateConfigError("constraint_set must be exactly cxp-gate-1 version 1")
    rttl = parsed["reservation_ttl"]
    if not _is_safe_integer(rttl) or rttl <= 0:
        raise GateConfigError("reservation_ttl must be a positive integer")
    st = parsed["side_effect_tools"]
    if not isinstance(st, list) or not all(isinstance(x, str) for x in st):
        raise GateConfigError("side_effect_tools must be an array of strings")
    return {
        "trusted_issuers": list(ti),
        "max_age": {k: ma[k] for k in ("key", "revocation", "breakers", "replay", "velocity")},
        "constraint_set": {"id": "cxp-gate-1", "version": "1"},
        "reservation_ttl": rttl,
        "side_effect_tools": list(st),
    }


# ---------------------------------------------------------------------------
# Canonical authorization view (draft §6)
# ---------------------------------------------------------------------------

def _valid_constraint_shape(c: Any) -> bool:
    if not _is_plain_object(c):
        return False
    if not _has_exact_keys(c, ("constraint_type", "path"), ("value", "min", "max")):
        return False
    if not isinstance(c["constraint_type"], str):
        return False
    if not _is_arguments_path(c["path"]):
        return False
    ctype = c["constraint_type"]
    if ctype == "exact":
        if "value" not in c:
            return False
        if "min" in c or "max" in c:
            return False
        return True
    if ctype == "range":
        if "value" in c:
            return False
        if not _is_number(c.get("min")) or not math.isfinite(c["min"]):
            return False
        if not _is_number(c.get("max")) or not math.isfinite(c["max"]):
            return False
        return c["min"] <= c["max"]
    return True


def _valid_limit_shape(l: Any) -> bool:
    if not _is_plain_object(l):
        return False
    if not _is_non_empty_string(l.get("id")):
        return False
    if l.get("kind") == "calls":
        if not _has_exact_keys(l, ("id", "kind", "limit", "window_seconds")):
            return False
        if not _is_safe_integer(l.get("limit")) or l["limit"] < 0:
            return False
        return _is_safe_integer(l.get("window_seconds")) and l["window_seconds"] > 0
    if l.get("kind") == "spend":
        if not _has_exact_keys(
            l, ("id", "kind", "limit", "extractor", "unit_extractor", "unit", "window_seconds")
        ):
            return False
        if not _is_number(l.get("limit")) or not math.isfinite(l["limit"]) or l["limit"] < 0:
            return False
        if not _is_arguments_path(l.get("extractor")) or not _is_arguments_path(l.get("unit_extractor")):
            return False
        if not _is_non_empty_string(l.get("unit")):
            return False
        return _is_safe_integer(l.get("window_seconds")) and l["window_seconds"] > 0
    return False


def validate_view(parsed: Any) -> dict[str, Any] | None:
    if not _is_plain_object(parsed):
        return None
    if not _has_exact_keys(parsed, VIEW_REQUIRED, ("artifact_sha256",)):
        return None
    if not _is_number(parsed.get("version")) or parsed.get("version") != 0:
        return None
    if not _is_non_empty_string(parsed.get("issuer")):
        return None
    if not _is_non_empty_string(parsed.get("caller")):
        return None
    if not _is_non_empty_string(parsed.get("audience")):
        return None
    if _parse_timestamp_ms(parsed.get("valid_from")) is None:
        return None
    if _parse_timestamp_ms(parsed.get("valid_until")) is None:
        return None
    if not isinstance(parsed.get("call_digest"), str) or not LH64_RE.match(parsed["call_digest"]):
        return None
    if "artifact_sha256" in parsed:
        if not isinstance(parsed["artifact_sha256"], str) or not LH64_RE.match(parsed["artifact_sha256"]):
            return None
    key_refs = parsed.get("key_refs")
    if not isinstance(key_refs, list) or not key_refs:
        return None
    seen_kids: set[str] = set()
    for kr in key_refs:
        if not _is_plain_object(kr) or not _has_exact_keys(kr, ("kid", "epoch")):
            return None
        if not _is_non_empty_string(kr.get("kid")) or not _is_safe_integer(kr.get("epoch")):
            return None
        if kr["kid"] in seen_kids:
            return None
        seen_kids.add(kr["kid"])
    tools = parsed.get("tools")
    if not isinstance(tools, list):
        return None
    seen_tools: set[str] = set()
    for t in tools:
        if not isinstance(t, str) or t in seen_tools:
            return None
        seen_tools.add(t)
    constraints = parsed.get("constraints")
    if not isinstance(constraints, list):
        return None
    if any(not _valid_constraint_shape(c) for c in constraints):
        return None
    limits = parsed.get("limits")
    if not isinstance(limits, list):
        return None
    seen_limit_ids: set[str] = set()
    for l in limits:
        if not _valid_limit_shape(l) or l["id"] in seen_limit_ids:
            return None
        seen_limit_ids.add(l["id"])
    proof = parsed.get("proof")
    if not _is_plain_object(proof) or not _has_exact_keys(proof, ("id",)):
        return None
    if not _is_non_empty_string(proof.get("id")):
        return None
    return parsed


# ---------------------------------------------------------------------------
# Tool contract (draft §7)
# ---------------------------------------------------------------------------

def _validate_contract(
    parsed: Any, call_tool: str, config: dict[str, Any], view: dict[str, Any]
) -> dict[str, Any] | None:
    if not _is_plain_object(parsed):
        return None
    if not _has_exact_keys(
        parsed,
        ("version", "contract_id", "tool", "constraint_set", "allowed_paths", "extractors"),
    ):
        return None
    if not _is_number(parsed.get("version")) or parsed.get("version") != 0:
        return None
    if not _is_non_empty_string(parsed.get("contract_id")):
        return None
    if not isinstance(parsed.get("tool"), str) or parsed["tool"] != call_tool:
        return None
    cs = parsed.get("constraint_set")
    if (
        not _is_plain_object(cs)
        or not _has_exact_keys(cs, ("id", "version"))
        or cs.get("id") != config["constraint_set"]["id"]
        or cs.get("version") != config["constraint_set"]["version"]
    ):
        return None
    allowed_paths = parsed.get("allowed_paths")
    if not isinstance(allowed_paths, list):
        return None
    allowed: set[str] = set()
    for p in allowed_paths:
        if not _is_arguments_path(p) or p in allowed or _path_has_forbidden_segment(p):
            return None
        allowed.add(p)
    extractors = parsed.get("extractors")
    if not isinstance(extractors, list):
        return None
    seen_extractors: set[str] = set()
    for ex in extractors:
        if not _is_plain_object(ex) or not _has_exact_keys(ex, ("path", "type")):
            return None
        if not _is_arguments_path(ex.get("path")) or ex["path"] not in allowed:
            return None
        if not isinstance(ex.get("type"), str):
            return None
        if ex["path"] in seen_extractors:
            return None
        seen_extractors.add(ex["path"])
    for c in view["constraints"]:
        if c["path"] not in allowed:
            return None
    return parsed


def _extract_contract_id(parsed: Any) -> str | None:
    if _is_plain_object(parsed) and isinstance(parsed.get("contract_id"), str) and parsed["contract_id"]:
        return parsed["contract_id"]
    return None


# ---------------------------------------------------------------------------
# Live-state snapshot (draft §8)
# ---------------------------------------------------------------------------

def _parse_snapshot(
    raw: Any,
    view: dict[str, Any],
    config: dict[str, Any],
    eval_ms: int,
    side_effect_tool: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    def fail(error: str) -> tuple[None, str]:
        return None, error

    if not _is_plain_object(raw):
        return fail("invalid")
    for k in raw:
        if k not in TOP_LEVEL_REQUIRED and k not in TOP_LEVEL_OPTIONAL:
            return fail("invalid")
    if "version" not in raw:
        return fail("invalid")
    if not _is_number(raw["version"]) or raw["version"] != 0:
        return fail("invalid")
    for k in TOP_LEVEL_REQUIRED:
        if k not in raw:
            return fail("missing")
    if not _is_non_empty_string(raw.get("snapshot_id")):
        return fail("invalid")
    observed_ms = _parse_timestamp_ms(raw.get("observed_at"))
    if observed_ms is None:
        return fail("invalid")
    if observed_ms > eval_ms:
        return fail("invalid")

    key = raw.get("key")
    if not _is_plain_object(key):
        return fail("invalid")
    if not _has_exact_keys(key, ("as_of", "entries")):
        return fail("invalid")
    key_as_of_ms = _parse_timestamp_ms(key.get("as_of"))
    if key_as_of_ms is None:
        return fail("invalid")
    if not isinstance(key.get("entries"), list):
        return fail("invalid")
    if key_as_of_ms > observed_ms:
        return fail("invalid")

    revocation = raw.get("revocation")
    if not _is_plain_object(revocation):
        return fail("invalid")
    if not _has_exact_keys(revocation, ("as_of", "complete", "authorization_status")):
        return fail("invalid")
    rev_as_of_ms = _parse_timestamp_ms(revocation.get("as_of"))
    if rev_as_of_ms is None:
        return fail("invalid")
    if rev_as_of_ms > observed_ms:
        return fail("invalid")
    if not isinstance(revocation.get("complete"), bool):
        return fail("invalid")
    if revocation.get("authorization_status") not in ("valid", "revoked"):
        return fail("invalid")

    breakers = raw.get("breakers")
    if not _is_plain_object(breakers):
        return fail("invalid")
    if not _has_exact_keys(breakers, ("as_of", "complete", "entries")):
        return fail("invalid")
    br_as_of_ms = _parse_timestamp_ms(breakers.get("as_of"))
    if br_as_of_ms is None:
        return fail("invalid")
    if br_as_of_ms > observed_ms:
        return fail("invalid")
    if not isinstance(breakers.get("complete"), bool):
        return fail("invalid")
    if not isinstance(breakers.get("entries"), list):
        return fail("invalid")
    for be in breakers["entries"]:
        if not _is_plain_object(be) or not _has_exact_keys(be, ("scope", "target", "active", "effective_at")):
            return fail("invalid")
        if be.get("scope") not in ("caller", "tool", "audience", "key"):
            return fail("invalid")
        if not _is_non_empty_string(be.get("target")):
            return fail("invalid")
        if not isinstance(be.get("active"), bool):
            return fail("invalid")
        if _parse_timestamp_ms(be.get("effective_at")) is None:
            return fail("invalid")

    velocity = raw.get("velocity")
    if not _is_plain_object(velocity):
        return fail("invalid")
    if not _has_exact_keys(velocity, ("as_of", "store_id", "windows")):
        return fail("invalid")
    vel_as_of_ms = _parse_timestamp_ms(velocity.get("as_of"))
    if vel_as_of_ms is None:
        return fail("invalid")
    if vel_as_of_ms > observed_ms:
        return fail("invalid")
    if not _is_non_empty_string(velocity.get("store_id")):
        return fail("invalid")
    if not isinstance(velocity.get("windows"), list):
        return fail("invalid")

    replay = None
    if "replay" in raw:
        rr = raw["replay"]
        if not _is_plain_object(rr) or not _has_exact_keys(rr, ("as_of", "complete", "proof_id", "status")):
            return fail("invalid")
        rr_as_of_ms = _parse_timestamp_ms(rr.get("as_of"))
        if rr_as_of_ms is None:
            return fail("invalid")
        if rr_as_of_ms > observed_ms:
            return fail("invalid")
        if not isinstance(rr.get("complete"), bool):
            return fail("invalid")
        if not _is_non_empty_string(rr.get("proof_id")):
            return fail("invalid")
        if rr.get("status") not in ("unseen", "seen"):
            return fail("invalid")
        if rr.get("proof_id") != view["proof"]["id"]:
            return fail("invalid")
        replay = rr
    elif side_effect_tool:
        return fail("missing")

    seen_kids: set[str] = set()
    for ke in key["entries"]:
        if not _is_plain_object(ke):
            return fail("invalid")
        if not _has_exact_keys(ke, ("kid", "epoch", "status", "not_before", "not_after"), ("grace_until",)):
            return fail("invalid")
        if not _is_non_empty_string(ke.get("kid")) or ke["kid"] in seen_kids:
            return fail("invalid")
        seen_kids.add(ke["kid"])
        if not _is_safe_integer(ke.get("epoch")):
            return fail("invalid")
        if ke.get("status") not in ("active", "grace", "revoked"):
            return fail("invalid")
        if _parse_timestamp_ms(ke.get("not_before")) is None or _parse_timestamp_ms(ke.get("not_after")) is None:
            return fail("invalid")
        if "grace_until" in ke:
            if _parse_timestamp_ms(ke.get("grace_until")) is None:
                return fail("invalid")
            if ke.get("status") != "grace":
                return fail("invalid")

    for kr in view["key_refs"]:
        if not any(_is_plain_object(ke) and ke.get("kid") == kr["kid"] for ke in key["entries"]):
            return fail("missing")
    view_limit_ids = {l["id"] for l in view["limits"]}
    seen_window_ids: set[str] = set()
    for w in velocity["windows"]:
        if not _is_plain_object(w) or not _has_exact_keys(w, ("id", "kind", "committed", "reserved")):
            return fail("invalid")
        if not _is_non_empty_string(w.get("id")) or w["id"] in seen_window_ids:
            return fail("invalid")
        seen_window_ids.add(w["id"])
        if w.get("kind") not in ("calls", "spend"):
            return fail("invalid")
        if w["id"] not in view_limit_ids:
            return fail("invalid")
    for l in view["limits"]:
        if l["id"] not in seen_window_ids:
            return fail("missing")

    if revocation.get("complete") is not True:
        return fail("invalid")
    if breakers.get("complete") is not True:
        return fail("invalid")
    if replay is not None and replay.get("complete") is not True:
        return fail("invalid")

    limit_by_id = {l["id"]: l for l in view["limits"]}
    for w in velocity["windows"]:
        if not _is_plain_object(w):
            return fail("invalid")
        lim = limit_by_id[w["id"]]
        if w.get("kind") != lim["kind"]:
            return fail("invalid")
        if w.get("kind") == "calls":
            if not _is_safe_integer(w.get("committed")) or w["committed"] < 0:
                return fail("invalid")
            if not _is_safe_integer(w.get("reserved")) or w["reserved"] < 0:
                return fail("invalid")
        else:
            if not _is_number(w.get("committed")) or not math.isfinite(w["committed"]) or w["committed"] < 0:
                return fail("invalid")
            if not _is_number(w.get("reserved")) or not math.isfinite(w["reserved"]) or w["reserved"] < 0:
                return fail("invalid")

    def stale(as_of: Any, max_age: int) -> bool:
        ms = _parse_timestamp_ms(as_of)
        if ms is None:
            return True
        if ms > eval_ms:
            return True
        return eval_ms - ms > max_age * 1000

    ma = config["max_age"]
    if stale(key.get("as_of"), ma["key"]):
        return fail("stale")
    if stale(revocation.get("as_of"), ma["revocation"]):
        return fail("stale")
    if stale(breakers.get("as_of"), ma["breakers"]):
        return fail("stale")
    if replay is not None and stale(replay.get("as_of"), ma["replay"]):
        return fail("stale")
    if stale(velocity.get("as_of"), ma["velocity"]):
        return fail("stale")

    return raw, None


# ---------------------------------------------------------------------------
# Store interfaces (draft §10, §11)
# ---------------------------------------------------------------------------

class InMemoryToolGateStore:
    """Zero-dependency reference store used by KATs and local tests."""

    def __init__(self, options: dict[str, Any] | None = None) -> None:
        options = options or {}
        self._windows: dict[str, dict[str, float]] = {}
        self._proofs: dict[str, str] = {}
        self._reservations: dict[str, list[dict[str, Any]]] = {}
        self._seq = 0
        for wid, w in (options.get("windows") or {}).items():
            self._windows[wid] = {"committed": w["committed"], "reserved": w["reserved"]}
        for pid, status in (options.get("proofs") or {}).items():
            self._proofs[pid] = status

    def check_and_reserve(self, request: dict[str, Any]) -> dict[str, Any]:
        exhausted: list[str] = []
        for l in request["limits"]:
            current = self._windows.get(l["id"]) or {"committed": l["committed"], "reserved": l["reserved"]}
            usage = current["committed"] + current["reserved"]
            if usage + l["requested_amount"] > l["limit"]:
                exhausted.append(l["id"])
        if exhausted:
            return {"outcome": "exhausted", "limit_ids": exhausted}
        if not request["create_reservation"]:
            return {"outcome": "available"}
        self._seq += 1
        reservation_id = f"res-{self._seq}"
        stored: list[dict[str, Any]] = []
        for l in request["limits"]:
            current = self._windows.get(l["id"]) or {"committed": l["committed"], "reserved": l["reserved"]}
            self._windows[l["id"]] = {
                "committed": current["committed"],
                "reserved": current["reserved"] + l["requested_amount"],
            }
            stored.append(dict(l))
        self._reservations[reservation_id] = stored
        return {"outcome": "available", "reservation_id": reservation_id}

    def release_reservation(self, reservation_id: str, _at: str) -> dict[str, Any]:
        limits = self._reservations.get(reservation_id)
        if limits is None:
            return {"confirmed": False}
        for l in limits:
            current = self._windows.get(l["id"])
            if current is not None:
                current["reserved"] = max(0, current["reserved"] - l["requested_amount"])
        del self._reservations[reservation_id]
        return {"confirmed": True}

    def commit_reservation(self, reservation_id: str, _at: str) -> None:
        limits = self._reservations.get(reservation_id)
        if limits is None:
            return
        for l in limits:
            current = self._windows.get(l["id"])
            if current is not None:
                current["reserved"] = max(0, current["reserved"] - l["requested_amount"])
                current["committed"] += l["requested_amount"]
        del self._reservations[reservation_id]

    def mark_proof(self, proof_id: str, _at: str) -> dict[str, Any]:
        if self._proofs.get(proof_id) == "seen":
            return {"outcome": "already_consumed"}
        self._proofs[proof_id] = "seen"
        return {"outcome": "marked"}


# ---------------------------------------------------------------------------
# Step 9 helpers
# ---------------------------------------------------------------------------

def _enumerate_leaf_paths(obj: dict[str, Any], prefix: str) -> list[str]:
    out: list[str] = []
    for key in obj:
        path = f"{prefix}.{key}"
        value = obj[key]
        if _is_plain_object(value):
            out.extend(_enumerate_leaf_paths(value, path))
        else:
            out.append(path)
    return out


def _resolve_argument(args_obj: dict[str, Any], path: str) -> tuple[str, Any]:
    segs = path.split(".")
    if not segs or segs[0] != "arguments":
        return ("type_mismatch", None)
    cur: Any = args_obj
    for seg in segs[1:]:
        if seg in FORBIDDEN_SEGMENTS:
            return ("type_mismatch", None)
        if isinstance(cur, list):
            return ("type_mismatch", None)
        if not _is_plain_object(cur):
            return ("missing", None)
        if seg not in cur:
            return ("missing", None)
        cur = cur[seg]
    if cur is None:
        return ("missing", None)
    if isinstance(cur, str) and len(cur.strip()) == 0:
        return ("missing", None)
    return ("value", cur)


def _value_matches_extractor_type(v: Any, typ: str) -> bool:
    if typ == "string":
        return isinstance(v, str)
    if typ == "number":
        return _is_number(v) and math.isfinite(v)
    if typ == "boolean":
        return isinstance(v, bool)
    return False


def _json_type_of(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def _canonical_string_eq(a: Any, b: Any) -> bool:
    if _json_type_of(a) != _json_type_of(b):
        return False
    try:
        return canonicalize(a) == canonicalize(b)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Evaluation API
# ---------------------------------------------------------------------------

def _build_checks(failed_step: int | None, reason: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for step in range(1, 12):
        if failed_step is None or step < failed_step:
            out.append({"step": step, "result": "pass", "reason_code": None})
        elif step == failed_step:
            out.append({"step": step, "result": "fail", "reason_code": reason})
        else:
            out.append({"step": step, "result": "not_run", "reason_code": None})
    return out


def _evaluate_flow(
    *,
    call: Any,
    view: Any,
    contract: Any,
    contracts: Any,
    snapshot_input: Any,
    config: Any,
    evaluation_time: str,
    disposition: str,
    dispatch: Callable[[], Any] | None,
) -> Generator[tuple[Any, ...], Any, dict[str, Any]]:
    if isinstance(config, (str, bytes, bytearray)):
        cfg = parse_gate_config(config)
    elif _is_plain_object(config):
        cfg = config
    else:
        raise GateConfigError("invalid gate configuration")
    if (
        not _is_plain_object(cfg.get("constraint_set"))
        or cfg["constraint_set"].get("id") != "cxp-gate-1"
        or cfg["constraint_set"].get("version") != "1"
    ):
        raise GateConfigError("invalid constraint_set")
    eval_ms = _parse_timestamp_ms(evaluation_time)
    if eval_ms is None:
        raise GateInputError("invalid evaluation_time")
    if disposition not in ("enforce", "audit_only"):
        raise GateInputError("invalid disposition")
    enforce = disposition == "enforce"

    parsed_call: dict[str, Any] | None = None
    call_digest: str | None = None
    view_obj: dict[str, Any] | None = None
    view_sha: str | None = None
    contract_id: str | None = None
    state_value: Any = None
    snap: dict[str, Any] | None = None
    contract_obj: dict[str, Any] | None = None
    created_reservation_id: str | None = None
    reservation_final: str | None = None
    allow_dispatch = True

    def finish(
        failed_step: int | None,
        reason: str,
        *,
        dispatch_override: bool | None = None,
    ) -> dict[str, Any]:
        decision = "allow" if reason == "allowed" else "deny"
        action_taken = "blocked" if enforce and decision == "deny" else "forwarded"
        if parsed_call is None:
            call_binding = {"tool": None, "caller": None, "audience": None, "call_digest": None}
        else:
            call_binding = {
                "tool": parsed_call["tool"],
                "caller": parsed_call["caller"],
                "audience": parsed_call["audience"],
                "call_digest": call_digest,
            }
        reservation = (
            None
            if created_reservation_id is None
            else {"id": created_reservation_id, "state": reservation_final or "committed"}
        )
        receipt = {
            "version": 0,
            "receipt_id": f"rec-{secrets.token_hex(12)}",
            "evaluation_time": evaluation_time,
            "disposition": disposition,
            "decision": decision,
            "reason_code": reason,
            "action_taken": action_taken,
            "call_binding": call_binding,
            "view_sha256": view_sha,
            "contract_id": contract_id,
            "state": state_value,
            "checks": _build_checks(failed_step, None if failed_step is None else reason),
            "reservation": reservation,
        }
        if dispatch_override is not None:
            should_dispatch = dispatch_override
        elif disposition == "audit_only":
            should_dispatch = True
        else:
            should_dispatch = decision == "allow" and allow_dispatch
        return {
            "decision": decision,
            "reason_code": reason,
            "action_taken": action_taken,
            "receipt": receipt,
            "dispatch": should_dispatch,
        }

    # Step 1: parse call bytes and compute digest.
    try:
        raw_call = parse_strict_json(call)
        if (
            _is_plain_object(raw_call)
            and _has_exact_keys(raw_call, ("tool", "caller", "audience", "arguments"))
            and isinstance(raw_call["tool"], str)
            and isinstance(raw_call["caller"], str)
            and isinstance(raw_call["audience"], str)
            and _is_plain_object(raw_call["arguments"])
        ):
            parsed_call = raw_call
    except Exception:
        parsed_call = None
    if parsed_call is None:
        yield from ()
        return finish(1, "call_malformed")
    call_digest = canonical_digest(parsed_call)

    # Step 2: validate provider view and compute digest.
    if view is None:
        yield from ()
        return finish(2, "authorization_view_invalid")
    try:
        raw_view = parse_strict_json(view)
        view_obj = validate_view(raw_view)
        if view_obj is not None:
            view_sha = canonical_digest(raw_view)
    except Exception:
        view_obj = None
    if view_obj is None or view_sha is None:
        yield from ()
        return finish(2, "authorization_view_invalid")

    # Step 3: bind view to call.
    if view_obj["issuer"] not in cfg["trusted_issuers"]:
        yield from ()
        return finish(3, "authorization_issuer_untrusted")
    if view_obj["caller"] != parsed_call["caller"]:
        yield from ()
        return finish(3, "authorization_caller_mismatch")
    if view_obj["audience"] != parsed_call["audience"]:
        yield from ()
        return finish(3, "authorization_audience_mismatch")
    valid_from_ms = _parse_timestamp_ms(view_obj["valid_from"])
    valid_until_ms = _parse_timestamp_ms(view_obj["valid_until"])
    if valid_from_ms is None or valid_until_ms is None:
        yield from ()
        return finish(2, "authorization_view_invalid")
    if eval_ms < valid_from_ms:
        yield from ()
        return finish(3, "authorization_not_yet_valid")
    if eval_ms >= valid_until_ms:
        yield from ()
        return finish(3, "authorization_expired")
    if parsed_call["tool"] not in view_obj["tools"]:
        yield from ()
        return finish(3, "tool_not_allowed")
    if view_obj["call_digest"] != call_digest:
        yield from ()
        return finish(3, "call_binding_mismatch")

    # Step 4: select and validate contract.
    contract_raw: Any = None
    if contracts is not None:
        if isinstance(contracts, dict):
            contract_raw = contracts.get(parsed_call["tool"])
        else:
            try:
                contract_raw = contracts.get(parsed_call["tool"])
            except Exception:
                contract_raw = None
    else:
        contract_raw = contract
    if contract_raw is None:
        yield from ()
        return finish(4, "unregistered_tool_contract")
    if isinstance(contract_raw, (str, bytes, bytearray)) and len(contract_raw) == 0:
        yield from ()
        return finish(4, "unregistered_tool_contract")
    try:
        contract_parsed = parse_strict_json(contract_raw)
    except Exception:
        yield from ()
        return finish(4, "contract_invalid")
    contract_id = _extract_contract_id(contract_parsed)
    contract_obj = _validate_contract(contract_parsed, parsed_call["tool"], cfg, view_obj)
    if contract_obj is None:
        yield from ()
        return finish(4, "contract_invalid")

    # Step 5: load and validate provider snapshot (caller snapshot ignored).
    side_effect_tool = parsed_call["tool"] in cfg["side_effect_tools"]
    if snapshot_input is None:
        yield from ()
        return finish(5, "live_state_missing")
    try:
        raw_snapshot = parse_strict_json(snapshot_input)
    except Exception:
        yield from ()
        return finish(5, "live_state_invalid")
    state_value = raw_snapshot
    snap, snap_error = _parse_snapshot(raw_snapshot, view_obj, cfg, eval_ms, side_effect_tool)
    if snap_error is not None or snap is None:
        why = (
            "live_state_missing"
            if snap_error == "missing"
            else "live_state_stale" if snap_error == "stale" else "live_state_invalid"
        )
        yield from ()
        return finish(5, why)

    # Step 6: keys and revocation.
    for kr in view_obj["key_refs"]:
        ke = next((e for e in snap["key"]["entries"] if e["kid"] == kr["kid"]), None)
        if ke is None:
            yield from ()
            return finish(5, "live_state_missing")
        if ke["epoch"] != kr["epoch"]:
            yield from ()
            return finish(6, "key_epoch_mismatch")
        if ke["status"] == "revoked":
            yield from ()
            return finish(6, "key_revoked")
        nb = _parse_timestamp_ms(ke["not_before"])
        na = _parse_timestamp_ms(ke["not_after"])
        if nb is None or na is None or not (nb <= eval_ms < na):
            yield from ()
            return finish(6, "key_not_valid")
        if ke["status"] == "grace":
            if "grace_until" not in ke:
                yield from ()
                return finish(6, "key_not_valid")
            gu = _parse_timestamp_ms(ke["grace_until"])
            if gu is None or not (eval_ms < gu):
                yield from ()
                return finish(6, "key_not_valid")
    if snap["revocation"]["authorization_status"] == "revoked":
        yield from ()
        return finish(6, "authorization_revoked")

    # Step 7: circuit breakers.
    for be in snap["breakers"]["entries"]:
        applies = (
            (be["scope"] == "caller" and be["target"] == parsed_call["caller"])
            or (be["scope"] == "tool" and be["target"] == parsed_call["tool"])
            or (be["scope"] == "audience" and be["target"] == parsed_call["audience"])
            or (be["scope"] == "key" and any(kr["kid"] == be["target"] for kr in view_obj["key_refs"]))
        )
        eff = _parse_timestamp_ms(be["effective_at"])
        if applies and be["active"] and eff is not None and eff <= eval_ms:
            yield from ()
            return finish(7, "circuit_breaker_active")

    # Step 8: replay state.
    if side_effect_tool:
        if snap.get("replay") and snap["replay"]["status"] == "seen":
            yield from ()
            return finish(8, "proof_replayed")

    # Step 9.1: surface enumeration.
    allowed_set = set(contract_obj["allowed_paths"])
    for leaf in _enumerate_leaf_paths(parsed_call["arguments"], "arguments"):
        if leaf not in allowed_set:
            yield from ()
            return finish(9, "unexpected_argument")

    # Step 9.2: extractor recognition.
    extractor_by_path = {e["path"]: e for e in contract_obj["extractors"]}
    for ex in contract_obj["extractors"]:
        if ex["type"] not in EXTRACTOR_TYPES:
            yield from ()
            return finish(9, "unknown_extractor")
    for lim in view_obj["limits"]:
        if lim["kind"] != "spend":
            continue
        if lim["extractor"] not in extractor_by_path or lim["unit_extractor"] not in extractor_by_path:
            yield from ()
            return finish(9, "unknown_extractor")
    for c in view_obj["constraints"]:
        if c["path"] not in extractor_by_path:
            yield from ()
            return finish(9, "unknown_extractor")

    # Step 9.3: extraction.
    extracted_values: dict[str, Any] = {}
    for ex in contract_obj["extractors"]:
        kind, val = _resolve_argument(parsed_call["arguments"], ex["path"])
        if kind == "missing":
            yield from ()
            return finish(9, "missing_required_argument")
        if kind == "type_mismatch":
            yield from ()
            return finish(9, "argument_type_mismatch")
        if not _value_matches_extractor_type(val, ex["type"]):
            yield from ()
            return finish(9, "argument_type_mismatch")
        extracted_values[ex["path"]] = val

    # Step 9.4: constraint typing and spend extractor types.
    for c in view_obj["constraints"]:
        if c["constraint_type"] not in ("exact", "range"):
            yield from ()
            return finish(9, "unknown_constraint_type")
        if c["constraint_type"] == "range":
            if extractor_by_path[c["path"]]["type"] != "number":
                yield from ()
                return finish(9, "argument_type_mismatch")
    for lim in view_obj["limits"]:
        if lim["kind"] != "spend":
            continue
        if extractor_by_path[lim["extractor"]]["type"] != "number":
            yield from ()
            return finish(9, "argument_type_mismatch")
        if extractor_by_path[lim["unit_extractor"]]["type"] != "string":
            yield from ()
            return finish(9, "argument_type_mismatch")

    # Step 9.5: spend units.
    for lim in view_obj["limits"]:
        if lim["kind"] != "spend":
            continue
        if extracted_values.get(lim["unit_extractor"]) != lim["unit"]:
            yield from ()
            return finish(9, "spend_unit_mismatch")

    # Step 9.6: predicates and non-negative spend amount.
    for c in view_obj["constraints"]:
        v = extracted_values.get(c["path"])
        if c["constraint_type"] == "exact":
            if not _canonical_string_eq(v, c.get("value")):
                yield from ()
                return finish(9, "argument_constraint_failed")
        else:
            if not _is_number(v) or not (c["min"] <= v <= c["max"]):
                yield from ()
                return finish(9, "argument_constraint_failed")
    for lim in view_obj["limits"]:
        if lim["kind"] != "spend":
            continue
        amt = extracted_values.get(lim["extractor"])
        if not _is_number(amt) or amt < 0:
            yield from ()
            return finish(9, "argument_constraint_failed")

    # Step 10: velocity check and reserve.
    def release_confirmed(rid: str) -> Generator[tuple[Any, ...], Any, str]:
        try:
            r = yield ("release", rid, evaluation_time)
            return "released" if isinstance(r, dict) and r.get("confirmed") is True else "committed"
        except Exception:
            return "committed"

    window_by_id = {w["id"]: w for w in snap["velocity"]["windows"]}
    reserve_limits: list[dict[str, Any]] = []
    for lim in view_obj["limits"]:
        w = window_by_id[lim["id"]]
        requested = 1 if lim["kind"] == "calls" else extracted_values.get(lim["extractor"])
        if w["committed"] + w["reserved"] + requested > lim["limit"]:
            yield from ()
            return finish(10, "call_rate_exceeded" if lim["kind"] == "calls" else "spend_limit_exceeded")
        reserve_limits.append(
            {
                "id": lim["id"],
                "kind": lim["kind"],
                "limit": lim["limit"],
                "requested_amount": requested,
                "window_seconds": lim["window_seconds"],
                "committed": w["committed"],
                "reserved": w["reserved"],
            }
        )

    if reserve_limits:
        try:
            outcome = yield (
                "reserve",
                {
                    "evaluation_time": evaluation_time,
                    "reservation_ttl": cfg["reservation_ttl"],
                    "create_reservation": enforce,
                    "limits": reserve_limits,
                },
            )
        except Exception:
            outcome = {"outcome": "unknown", "creation": "unknown"}
        if not isinstance(outcome, dict):
            outcome = {"outcome": "unknown", "creation": "unknown"}
        out_kind = outcome.get("outcome")
        if out_kind == "exhausted":
            exhausted_set = set(outcome.get("limit_ids") or [])
            first = next((l for l in reserve_limits if l["id"] in exhausted_set), reserve_limits[0])
            yield from ()
            return finish(10, "call_rate_exceeded" if first["kind"] == "calls" else "spend_limit_exceeded")
        if out_kind in ("failure", "unknown"):
            if enforce:
                rid = outcome.get("reservation_id")
                creation = outcome.get("creation")
                if creation == "none":
                    pass
                elif creation == "confirmed" and isinstance(rid, str) and rid:
                    created_reservation_id = rid
                    reservation_final = yield from release_confirmed(rid)
                else:
                    created_reservation_id = (
                        rid if isinstance(rid, str) and rid else f"res-unconfirmed-{secrets.token_hex(8)}"
                    )
                    reservation_final = "committed"
            yield from ()
            return finish(10, "velocity_reservation_failed")
        if out_kind == "available":
            if enforce:
                rid = outcome.get("reservation_id")
                if isinstance(rid, str) and rid:
                    created_reservation_id = rid
                else:
                    created_reservation_id = f"res-unconfirmed-{secrets.token_hex(8)}"
                    reservation_final = "committed"
                    yield from ()
                    return finish(10, "velocity_reservation_failed")

    # Step 11: mark proof, decide, commit or release.
    if enforce and side_effect_tool:
        try:
            mark_outcome = yield ("proof", view_obj["proof"]["id"], evaluation_time)
        except Exception:
            mark_outcome = {"outcome": "unknown"}
        if not isinstance(mark_outcome, dict):
            mark_outcome = {"outcome": "unknown"}
        mk = mark_outcome.get("outcome")
        if mk == "already_consumed":
            if created_reservation_id is not None:
                reservation_final = yield from release_confirmed(created_reservation_id)
            yield from ()
            return finish(11, "proof_replayed")
        if mk in ("failure", "unknown"):
            if created_reservation_id is not None:
                reservation_final = yield from release_confirmed(created_reservation_id)
            yield from ()
            return finish(11, "replay_consume_failed")

    if enforce:
        disp: dict[str, Any] = {"status": "confirmed"}
        if dispatch is not None:
            try:
                raw_disp = dispatch()
                if isinstance(raw_disp, str):
                    disp = {"status": raw_disp}
                elif isinstance(raw_disp, dict):
                    disp = raw_disp
            except Exception:
                disp = {"status": "unknown"}
        status = disp.get("status")
        if status == "pre_dispatch_failure":
            if created_reservation_id is not None:
                reservation_final = yield from release_confirmed(created_reservation_id)
            yield from ()
            return finish(None, "allowed", dispatch_override=False)
        if status == "confirmed":
            if created_reservation_id is not None:
                reservation_final = "committed"
                try:
                    yield ("commit", created_reservation_id, evaluation_time)
                except Exception:
                    pass
            yield from ()
            return finish(None, "allowed", dispatch_override=True)
        if created_reservation_id is not None:
            reservation_final = "committed"
        yield from ()
        return finish(None, "allowed", dispatch_override=status == "unknown")
    yield from ()
    return finish(None, "allowed", dispatch_override=True)


def _invoke_sync_store(store: Any, op: tuple[Any, ...]) -> Any:
    kind = op[0]
    if kind == "release":
        return store.release_reservation(op[1], op[2])
    if kind == "reserve":
        return store.check_and_reserve(op[1])
    if kind == "proof":
        return store.mark_proof(op[1], op[2])
    if kind == "commit":
        return store.commit_reservation(op[1], op[2])
    raise GateInputError(f"unknown store op: {kind}")


def evaluate_tool_gate(
    call: Any,
    view: Any = None,
    contract: Any = None,
    snapshot: Any = None,
    config: Any = None,
    evaluation_time: Any = None,
    disposition: str = "enforce",
    store: Any = None,
    *,
    contracts: Any = None,
    dispatch: Callable[[], Any] | None = None,
    caller_view: Any = None,
    caller_snapshot: Any = None,
) -> dict[str, Any]:
    if store is None:
        store = InMemoryToolGateStore()
    gen = _evaluate_flow(
        call=call,
        view=view,
        contract=contract,
        contracts=contracts,
        snapshot_input=snapshot,
        config=config,
        evaluation_time=evaluation_time,
        disposition=disposition,
        dispatch=dispatch,
    )
    try:
        op = next(gen)
        while True:
            try:
                result = _invoke_sync_store(store, op)
            except Exception as exc:
                op = gen.throw(exc)
            else:
                op = gen.send(result)
    except StopIteration as stop:
        return stop.value


async def _invoke_async_store(store: Any, op: tuple[Any, ...]) -> Any:
    import inspect

    kind = op[0]
    if kind == "release":
        result = store.release_reservation(op[1], op[2])
    elif kind == "reserve":
        result = store.check_and_reserve(op[1])
    elif kind == "proof":
        result = store.mark_proof(op[1], op[2])
    elif kind == "commit":
        result = store.commit_reservation(op[1], op[2])
    else:
        raise GateInputError(f"unknown store op: {kind}")
    if inspect.isawaitable(result):
        return await result
    return result


async def evaluate_tool_gate_async(
    call: Any,
    view: Any = None,
    contract: Any = None,
    snapshot: Any = None,
    config: Any = None,
    evaluation_time: Any = None,
    disposition: str = "enforce",
    store: Any = None,
    *,
    contracts: Any = None,
    dispatch: Callable[[], Any] | None = None,
    caller_view: Any = None,
    caller_snapshot: Any = None,
) -> dict[str, Any]:
    if store is None:
        store = InMemoryToolGateStore()
    gen = _evaluate_flow(
        call=call,
        view=view,
        contract=contract,
        contracts=contracts,
        snapshot_input=snapshot,
        config=config,
        evaluation_time=evaluation_time,
        disposition=disposition,
        dispatch=dispatch,
    )
    try:
        op = next(gen)
        while True:
            try:
                result = await _invoke_async_store(store, op)
            except Exception as exc:
                op = gen.throw(exc)
            else:
                op = gen.send(result)
    except StopIteration as stop:
        return stop.value
