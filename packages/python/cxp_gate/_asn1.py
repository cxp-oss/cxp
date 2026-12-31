"""Strict DER encoding/decoding for ECDSA DSS (r, s) signatures.

Converts between DER ``SEQUENCE { INTEGER r, INTEGER s }`` and fixed-width
IEEE P1363 ``r || s`` signatures for P-256 (32-byte limbs) and P-384 (48-byte
limbs), rejecting non-minimal or ambiguous DER.
"""

from __future__ import annotations


def _encode_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER INTEGER must be non-negative")
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return b"\x02" + _encode_length(len(body)) + body


def _encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative DER length")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def encode_dss_signature(r: int, s: int) -> bytes:
    """Encodes non-negative ``(r, s)`` as a strict DER SEQUENCE of two INTEGERs."""
    body = _encode_integer(r) + _encode_integer(s)
    return b"\x30" + _encode_length(len(body)) + body


def _read_length(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ValueError("truncated DER length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or count > 4:
        raise ValueError("invalid DER length encoding")
    if pos + count > len(data):
        raise ValueError("truncated DER length")
    # Long-form length must be minimally encoded.
    if data[pos] == 0:
        raise ValueError("non-minimal DER length")
    length = int.from_bytes(data[pos : pos + count], "big")
    if length < 0x80:
        raise ValueError("non-minimal DER length")
    return length, pos + count


def _read_integer(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data) or data[pos] != 0x02:
        raise ValueError("expected DER INTEGER")
    length, pos = _read_length(data, pos + 1)
    end = pos + length
    if length == 0 or end > len(data):
        raise ValueError("invalid DER INTEGER length")
    body = data[pos:end]
    if body[0] & 0x80:
        raise ValueError("negative DER INTEGER")
    if length > 1 and body[0] == 0x00 and not (body[1] & 0x80):
        raise ValueError("non-minimal DER INTEGER")
    return int.from_bytes(body, "big"), end


def decode_dss_signature(der: bytes) -> tuple[int, int]:
    """Parses a strict DER SEQUENCE of exactly two non-negative INTEGERs."""
    raw = bytes(der)
    if not raw or raw[0] != 0x30:
        raise ValueError("expected DER SEQUENCE")
    length, pos = _read_length(raw, 1)
    if pos + length != len(raw):
        raise ValueError("trailing or truncated DER SEQUENCE")
    r, pos = _read_integer(raw, pos)
    s, pos = _read_integer(raw, pos)
    if pos != len(raw):
        raise ValueError("trailing data after DER integers")
    return r, s


def p1363_to_der(signature: bytes, limb_bytes: int) -> bytes:
    """Converts fixed-width ``r || s`` to strict DER."""
    raw = bytes(signature)
    if len(raw) != limb_bytes * 2:
        raise ValueError(f"Expected {limb_bytes * 2}-byte P1363 signature")
    r = int.from_bytes(raw[:limb_bytes], "big")
    s = int.from_bytes(raw[limb_bytes:], "big")
    return encode_dss_signature(r, s)


def der_to_p1363(der: bytes, limb_bytes: int) -> bytes:
    """Converts strict DER to fixed-width ``r || s``; rejects out-of-range limbs."""
    r, s = decode_dss_signature(der)
    limit = 1 << (limb_bytes * 8)
    if r >= limit or s >= limit:
        raise ValueError("DER ECDSA integer exceeds curve limb width")
    return r.to_bytes(limb_bytes, "big") + s.to_bytes(limb_bytes, "big")
