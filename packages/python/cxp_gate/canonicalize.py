"""
RFC 8785 (JSON Canonicalization Scheme - JCS) implementation for Python.
Byte-identical to @cxp-js/canonicalize (UTF-16 code unit property sorting,
strict duplicate-key rejection, finite-number checks, ES6 number serialization).
"""

from __future__ import annotations

import json
import math
from typing import Any

MAX_DEPTH = 128


def _utf16_sort_key(s: str) -> bytes:
    """RFC 8785 §3.2.3: Sort object property names by UTF-16 code units."""
    return s.encode("utf-16-be")


def compare_utf16_code_units(a: str, b: str) -> int:
    """Compares two strings strictly by UTF-16 code unit values (RFC 8785 §3.2.3)."""
    ab = a.encode("utf-16-be", "surrogatepass")
    bb = b.encode("utf-16-be", "surrogatepass")
    if ab < bb:
        return -1
    if ab > bb:
        return 1
    return 0


compareUtf16CodeUnits = compare_utf16_code_units


def _format_jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        # Convert to float if outside IEEE-754 exact safe integer range or keep exact
        if -9007199254740991 <= value <= 9007199254740991:
            return str(value)
        value = float(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 forbids NaN and Infinity")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    # Python repr(float) uses shortest round-trip Ryu/David Gay representation matching ES6
    s = repr(value)
    # Normalize exponent formatting: e+05 -> e+5, e-07 -> e-7
    if "e" in s or "E" in s:
        mantissa, exp = s.lower().split("e")
        exp_int = int(exp)
        if -6 <= exp_int < 21:
            # ES6 uses fixed-point notation in [1e-6, 1e21)
            # Reconstruct exact decimal string from mantissa and exponent
            neg = mantissa.startswith("-")
            if neg:
                mantissa = mantissa[1:]
            digits = mantissa.replace(".", "")
            dot_pos = mantissa.find(".")
            if dot_pos == -1:
                int_len = len(digits)
            else:
                int_len = dot_pos
            new_dot = int_len + exp_int
            if new_dot <= 0:
                fixed = "0." + ("0" * (-new_dot)) + digits
            elif new_dot >= len(digits):
                fixed = digits + ("0" * (new_dot - len(digits)))
            else:
                fixed = digits[:new_dot] + "." + digits[new_dot:]
            return ("-" if neg else "") + fixed
        sign = "+" if exp_int >= 0 else "-"
        return f"{mantissa}e{sign}{abs(exp_int)}"
    return s


def _encode_jcs_string(s: str) -> str:
    # Ensure no lone UTF-16 surrogates
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("RFC 8785 forbids lone UTF-16 surrogates")
    return json.dumps(s, ensure_ascii=False, separators=(",", ":"))


def _serialize(value: Any, depth: int, ancestors: set[int] | None = None) -> str:
    if depth > MAX_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds maximum ({MAX_DEPTH})")
    if ancestors is None:
        ancestors = set()
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _encode_jcs_string(value)
    to_json = getattr(value, "toJSON", None)
    if callable(to_json):
        value = to_json()
        if value is None:
            return "null"
        return _serialize(value, depth + 1, ancestors)
    if isinstance(value, (list, tuple)):
        ident = id(value)
        if ident in ancestors:
            raise TypeError("Cannot canonicalize circular structure")
        ancestors.add(ident)
        try:
            return "[" + ",".join(_serialize(item, depth + 1, ancestors) for item in value) + "]"
        finally:
            ancestors.discard(ident)
    if isinstance(value, dict):
        ident = id(value)
        if ident in ancestors:
            raise TypeError("Cannot canonicalize circular structure")
        ancestors.add(ident)
        try:
            keys = sorted(value.keys(), key=_utf16_sort_key)
            parts: list[str] = []
            for k in keys:
                if not isinstance(k, str):
                    raise TypeError("RFC 8785 object keys must be strings")
                v = value[k]
                if v is None:
                    parts.append(f"{_encode_jcs_string(k)}:null")
                else:
                    parts.append(f"{_encode_jcs_string(k)}:{_serialize(v, depth + 1, ancestors)}")
            return "{" + ",".join(parts) + "}"
        finally:
            ancestors.discard(ident)
    raise TypeError(f"Unsupported JSON value type for RFC 8785: {type(value).__name__}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"RFC 7493 duplicate JSON key rejected: {k!r}")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"RFC 8785 forbids {token}")


def _check_json_depth(value: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
        if isinstance(current, dict):
            for child in current.values():
                stack.append((child, depth + 1))
        elif isinstance(current, (list, tuple)):
            for child in current:
                stack.append((child, depth + 1))


def parse_json_strict(raw: str | bytes | bytearray, *, max_depth: int = MAX_DEPTH) -> Any:
    """Parses JSON rejecting duplicate keys, NaN/Infinity, and excessive nesting."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8")
    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_json_constant,
    )
    _check_json_depth(parsed, max_depth)
    return parsed


def canonicalize(value: Any) -> str:
    """Returns the RFC 8785 (JCS) canonical JSON string."""
    return _serialize(value, 0)


def canonicalize_to_bytes(value: Any) -> bytes:
    """Returns UTF-8 bytes of the RFC 8785 canonical JSON representation."""
    return canonicalize(value).encode("utf-8")


def canonicalize_json(
    raw_json: str | bytes | bytearray,
    options: dict[str, Any] | None = None,
    *,
    reject_duplicate_keys: bool = True,
) -> str:
    """Parses JSON and returns its RFC 8785 canonical string (rejects duplicate keys by default)."""
    if isinstance(raw_json, (bytes, bytearray)):
        raw_json = bytes(raw_json).decode("utf-8")
    if options is not None:
        if not isinstance(options, dict):
            raise TypeError("options must be a mapping")
        if "rejectDuplicateKeys" in options:
            reject_duplicate_keys = bool(options["rejectDuplicateKeys"])
        if "reject_duplicate_keys" in options:
            reject_duplicate_keys = bool(options["reject_duplicate_keys"])
    if reject_duplicate_keys:
        parsed = json.loads(raw_json, object_pairs_hook=_reject_duplicate_keys)
        # json.loads also accepts NaN/Infinity by default; convert to fail-closed.
    else:
        parsed = json.loads(raw_json)
    return canonicalize(parsed)


canonicalizeJson = canonicalize_json
canonicalizeToBytes = canonicalize_to_bytes
canonicalize_bytes = canonicalize_to_bytes
