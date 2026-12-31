"""
Distributed CXP gate stores (Python port of @cxp-js/gate-store).

Zero third-party dependencies:
- Redis RESP wire client + atomic nonce, velocity and tool-gate reservation stores
- PostgreSQL v3 wire client (trust/cleartext/MD5/SCRAM-SHA-256, optional TLS)
  + nonce, velocity and tool-gate reservation stores
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import math
import os
import re
import secrets
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, urlsplit

__all__ = [
    "PgClient",
    "PostgresNonceStore",
    "PostgresToolGateStore",
    "PostgresVelocityTracker",
    "RedisClient",
    "RedisNonceStore",
    "RedisToolGateStore",
    "RedisVelocityTracker",
    "RespError",
    "create_postgres_stores",
    "create_redis_stores",
]


# ---------------------------------------------------------------------------
# Redis RESP2 client
# ---------------------------------------------------------------------------


class RespError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = message.split(" ", 1)[0]


_RESP_MAX_BULK_BYTES = 64 * 1024 * 1024
_RESP_MAX_ARRAY_ITEMS = 1_000_000


def _parse_resp(buf: bytearray, offset: int) -> tuple[bool, Any, int]:
    if offset >= len(buf):
        return False, None, 0
    prefix = buf[offset]
    if prefix in (43, 45, 58):  # + - :
        crlf = buf.find(b"\r\n", offset + 1)
        if crlf == -1:
            return False, None, 0
        text = bytes(buf[offset + 1 : crlf]).decode("utf-8")
        nxt = crlf + 2
        if prefix == 43:
            return True, text, nxt
        if prefix == 45:
            return True, RespError(text), nxt
        try:
            return True, int(text, 10), nxt
        except ValueError as exc:
            raise ValueError(f"Invalid RESP integer: {text}") from exc
    if prefix == 36:  # $
        crlf = buf.find(b"\r\n", offset + 1)
        if crlf == -1:
            return False, None, 0
        len_text = bytes(buf[offset + 1 : crlf]).decode("utf-8")
        if not re.fullmatch(r"-?[0-9]+", len_text):
            raise ValueError(f"Invalid RESP bulk length: {len_text}")
        length = int(len_text, 10)
        if length < -1 or length > _RESP_MAX_BULK_BYTES:
            raise ValueError(f"Invalid RESP bulk length: {len_text}")
        if length == -1:
            return True, None, crlf + 2
        start = crlf + 2
        end = start + length
        if len(buf) < end + 2:
            return False, None, 0
        if bytes(buf[end : end + 2]) != b"\r\n":
            raise ValueError("Invalid RESP bulk terminator")
        return True, bytes(buf[start:end]).decode("utf-8"), end + 2
    if prefix == 42:  # *
        crlf = buf.find(b"\r\n", offset + 1)
        if crlf == -1:
            return False, None, 0
        count_text = bytes(buf[offset + 1 : crlf]).decode("utf-8")
        if not re.fullmatch(r"-?[0-9]+", count_text):
            raise ValueError(f"Invalid RESP array length: {count_text}")
        count = int(count_text, 10)
        if count < -1 or count > _RESP_MAX_ARRAY_ITEMS:
            raise ValueError(f"Invalid RESP array length: {count_text}")
        if count == -1:
            return True, None, crlf + 2
        items: list[Any] = []
        cursor = crlf + 2
        for _ in range(count):
            complete, value, cursor = _parse_resp(buf, cursor)
            if not complete:
                return False, None, 0
            items.append(value)
        return True, items, cursor
    raise ValueError(f"Unsupported RESP prefix byte: {prefix}")


def _encode_command(args: list[str]) -> bytes:
    parts: list[bytes] = [f"*{len(args)}\r\n".encode("utf-8")]
    for arg in args:
        raw = arg.encode("utf-8")
        parts.append(f"${len(raw)}\r\n".encode("utf-8"))
        parts.append(raw)
        parts.append(b"\r\n")
    return b"".join(parts)


def _opt_get(options: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in options and options[name] is not None:
            return options[name]
    return default


class RedisClient:
    """Minimal async Redis RESP2 client supporting URL/TLS/AUTH/SELECT."""

    def __init__(self, options: dict[str, Any] | None = None, **kwargs: Any) -> None:
        merged: dict[str, Any] = {}
        if options:
            merged.update(options)
        merged.update(kwargs)
        self.options = merged
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._buffer = bytearray()
        self._connected = False
        self._closed = False
        self._connect_lock = asyncio.Lock()
        self._cmd_lock = asyncio.Lock()

    def _resolved_endpoint(self) -> dict[str, Any]:
        o = self.options
        host = _opt_get(o, "host", default="127.0.0.1")
        port = int(_opt_get(o, "port", default=6379))
        username = _opt_get(o, "username")
        password = _opt_get(o, "password")
        db = int(_opt_get(o, "db", default=0))
        tls = _opt_get(o, "tls", default=False)
        url = _opt_get(o, "url")
        if url:
            parts = urlsplit(str(url))
            if parts.scheme not in ("redis", "rediss"):
                raise ValueError(f"Unsupported Redis URL protocol: {parts.scheme}:")
            if parts.scheme == "rediss":
                if "tls" not in o or o.get("tls") is None:
                    tls = True
            host = parts.hostname or host
            if parts.port:
                port = parts.port
            if parts.username:
                username = unquote(parts.username)
            if parts.password:
                password = unquote(parts.password)
            path = parts.path or ""
            if path and path != "/":
                parsed_db = path[1:]
                if not re.fullmatch(r"[0-9]+", parsed_db):
                    raise ValueError(f"Invalid Redis database in URL: {path}")
                db = int(parsed_db)
        return {
            "host": host,
            "port": port,
            "username": username,
            "password": password,
            "db": db,
            "tls": tls,
        }

    async def connect(self) -> None:
        if self._connected and self._writer is not None:
            return
        async with self._connect_lock:
            if self._connected and self._writer is not None:
                return
            if self._closed:
                raise RuntimeError("Redis client is closed")
            await self._establish()

    async def _establish(self) -> None:
        endpoint = self._resolved_endpoint()
        timeout = _opt_get(
            self.options, "connectTimeoutMs", "connect_timeout_ms", default=5000
        ) / 1000.0
        tls_opt = endpoint["tls"]
        ssl_ctx: ssl.SSLContext | None = None
        server_hostname: str | None = None
        if tls_opt:
            tls_dict = tls_opt if isinstance(tls_opt, dict) else {}
            reject = tls_dict.get("rejectUnauthorized", tls_dict.get("reject_unauthorized", True))
            ca = tls_dict.get("ca")
            if reject is False:
                ssl_ctx = ssl._create_unverified_context()
            else:
                ssl_ctx = ssl.create_default_context()
                if ca is not None:
                    if isinstance(ca, (bytes, bytearray)):
                        ssl_ctx.load_verify_locations(cadata=bytes(ca).decode("utf-8"))
                    else:
                        ssl_ctx.load_verify_locations(cafile=str(ca))
            server_hostname = tls_dict.get("servername") or endpoint["host"]

        async def _open():
            reader, writer = await asyncio.open_connection(
                endpoint["host"],
                endpoint["port"],
                ssl=ssl_ctx,
                server_hostname=server_hostname if ssl_ctx is not None else None,
            )
            return reader, writer

        try:
            reader, writer = await asyncio.wait_for(_open(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise RuntimeError(f"Redis connect timed out after {int(timeout * 1000)} ms") from exc
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
        except Exception:
            pass
        self._reader = reader
        self._writer = writer
        self._buffer = bytearray()
        try:
            if endpoint["password"] is not None or endpoint["username"] is not None:
                if endpoint["username"] is not None:
                    auth_args = ["AUTH", str(endpoint["username"]), str(endpoint["password"] or "")]
                else:
                    auth_args = ["AUTH", str(endpoint["password"] or "")]
                await self._execute(auth_args)
            if endpoint["db"] > 0:
                await self._execute(["SELECT", str(endpoint["db"])])
        except Exception:
            self._drop_connection()
            raise
        self._connected = True

    def _drop_connection(self) -> None:
        self._connected = False
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass

    async def _read_reply(self) -> Any:
        assert self._reader is not None
        while True:
            complete, value, offset = _parse_resp(self._buffer, 0)
            if complete:
                del self._buffer[:offset]
                if isinstance(value, RespError):
                    raise value
                return value
            chunk = await self._reader.read(65536)
            if not chunk:
                raise RuntimeError("Redis connection closed")
            self._buffer.extend(chunk)

    async def _execute(self, args: list[str]) -> Any:
        writer = self._writer
        if writer is None or writer.is_closing():
            raise RuntimeError("Redis connection is not established")
        timeout = _opt_get(
            self.options, "commandTimeoutMs", "command_timeout_ms", default=5000
        ) / 1000.0
        try:
            async def _roundtrip():
                writer.write(_encode_command(args))
                await writer.drain()
                return await self._read_reply()

            return await asyncio.wait_for(_roundtrip(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            self._drop_connection()
            raise RuntimeError(
                f"Redis command {args[0] if args else ''} timed out after {int(timeout * 1000)} ms"
            ) from exc
        except RespError:
            raise
        except Exception:
            self._drop_connection()
            raise

    async def command(self, args: list[str]) -> Any:
        await self.connect()
        async with self._cmd_lock:
            return await self._execute(args)

    async def close(self) -> None:
        self._closed = True
        self._connected = False
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Redis stores: atomic nonce, velocity and tool-gate reservations
# ---------------------------------------------------------------------------

_VELOCITY_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local amount = tonumber(ARGV[3])
local maxSpend = tonumber(ARGV[4])
local maxCalls = tonumber(ARGV[5])
local member = ARGV[6]
local cutoff = now - windowMs
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local entries = redis.call('ZRANGE', key, 0, -1)
local count = #entries
local spend = 0
for i = 1, count do
  local a = string.match(entries[i], '^[^|]*|([^|]*)|')
  if a then spend = spend + tonumber(a) end
end
if count + 1 > maxCalls then
  return {0, 'velocity_call_cap_exceeded', tostring(spend), tostring(count)}
end
if spend + amount > maxSpend + 1e-9 then
  return {0, 'velocity_spend_cap_exceeded', tostring(spend), tostring(count)}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, windowMs + 60000)
return {1, '', tostring(spend + amount), tostring(count + 1)}
"""

_RESERVE_LUA = """
local prefix = ARGV[1]
local nowMs = tonumber(ARGV[2])
local create = ARGV[3] == '1'
local rid = ARGV[4]
local expiresMs = tonumber(ARGV[5])
local limitCount = tonumber(ARGV[6])
local expKey = prefix .. 'expiring'

local expired = redis.call('ZRANGEBYSCORE', expKey, '-inf', nowMs)
for _, erid in ipairs(expired) do
  local rkey = prefix .. 'res:' .. erid
  local fields = redis.call('HGETALL', rkey)
  for i = 1, #fields, 2 do
    local field = fields[i]
    if string.sub(field, 1, 2) == 'l:' then
      local lid = string.sub(field, 3)
      local amt = tonumber(fields[i + 1])
      local wkey = prefix .. 'win:' .. lid
      local reserved = tonumber(redis.call('HGET', wkey, 'reserved') or '0')
      local committed = tonumber(redis.call('HGET', wkey, 'committed') or '0')
      local nr = reserved - amt
      if nr < 0 then nr = 0 end
      redis.call('HSET', wkey, 'reserved', tostring(nr), 'committed', tostring(committed + amt))
    end
  end
  redis.call('DEL', rkey)
  redis.call('ZREM', expKey, erid)
end

local exhausted = {}
local limits = {}
local idx = 7
for i = 1, limitCount do
  local lid = ARGV[idx]
  local limit = tonumber(ARGV[idx + 1])
  local requested = tonumber(ARGV[idx + 2])
  local committedSeed = tonumber(ARGV[idx + 3])
  local reservedSeed = tonumber(ARGV[idx + 4])
  idx = idx + 5
  local wkey = prefix .. 'win:' .. lid
  local exists = redis.call('EXISTS', wkey) == 1
  local committed = tonumber(redis.call('HGET', wkey, 'committed') or '')
  local reserved = tonumber(redis.call('HGET', wkey, 'reserved') or '')
  if committed == nil then committed = committedSeed end
  if reserved == nil then reserved = reservedSeed end
  limits[i] = { lid = lid, requested = requested, committed = committed, reserved = reserved, exists = exists }
  if committed + reserved + requested > limit then
    table.insert(exhausted, lid)
  end
end

if #exhausted > 0 then
  local out = {0}
  for _, lid in ipairs(exhausted) do table.insert(out, lid) end
  return out
end

if not create then
  return {1}
end

for i = 1, #limits do
  local l = limits[i]
  local wkey = prefix .. 'win:' .. l.lid
  if l.exists then
    redis.call('HSET', wkey, 'reserved', tostring(l.reserved + l.requested))
  else
    redis.call('HSET', wkey, 'committed', tostring(l.committed), 'reserved', tostring(l.reserved + l.requested))
  end
end

local rkey = prefix .. 'res:' .. rid
redis.call('DEL', rkey)
redis.call('HSET', rkey, 'created_ms', ARGV[2], 'expires_ms', ARGV[5])
for i = 1, #limits do
  redis.call('HSET', rkey, 'l:' .. limits[i].lid, tostring(limits[i].requested))
end
redis.call('ZADD', expKey, expiresMs, rid)
return {2, rid}
"""

_RELEASE_LUA = """
local prefix = ARGV[1]
local rid = ARGV[2]
local nowMs = tonumber(ARGV[3])
local rkey = prefix .. 'res:' .. rid
if redis.call('EXISTS', rkey) == 0 then return 0 end
local expiresMs = tonumber(redis.call('HGET', rkey, 'expires_ms') or '0')
local asCommit = expiresMs <= nowMs
local fields = redis.call('HGETALL', rkey)
for i = 1, #fields, 2 do
  local field = fields[i]
  if string.sub(field, 1, 2) == 'l:' then
    local lid = string.sub(field, 3)
    local amt = tonumber(fields[i + 1])
    local wkey = prefix .. 'win:' .. lid
    local reserved = tonumber(redis.call('HGET', wkey, 'reserved') or '0')
    local nr = reserved - amt
    if nr < 0 then nr = 0 end
    if asCommit then
      local committed = tonumber(redis.call('HGET', wkey, 'committed') or '0')
      redis.call('HSET', wkey, 'reserved', tostring(nr), 'committed', tostring(committed + amt))
    else
      redis.call('HSET', wkey, 'reserved', tostring(nr))
    end
  end
end
redis.call('DEL', rkey)
redis.call('ZREM', prefix .. 'expiring', rid)
if asCommit then return 0 end
return 1
"""

_COMMIT_LUA = """
local prefix = ARGV[1]
local rid = ARGV[2]
local rkey = prefix .. 'res:' .. rid
if redis.call('EXISTS', rkey) == 0 then return 0 end
local fields = redis.call('HGETALL', rkey)
for i = 1, #fields, 2 do
  local field = fields[i]
  if string.sub(field, 1, 2) == 'l:' then
    local lid = string.sub(field, 3)
    local amt = tonumber(fields[i + 1])
    local wkey = prefix .. 'win:' .. lid
    local reserved = tonumber(redis.call('HGET', wkey, 'reserved') or '0')
    local committed = tonumber(redis.call('HGET', wkey, 'committed') or '0')
    local nr = reserved - amt
    if nr < 0 then nr = 0 end
    redis.call('HSET', wkey, 'reserved', tostring(nr), 'committed', tostring(committed + amt))
  end
end
redis.call('DEL', rkey)
redis.call('ZREM', prefix .. 'expiring', rid)
return 1
"""


def _parse_at_ms(at: str) -> int:
    try:
        dt = datetime.fromisoformat(str(at).replace("Z", "+00:00"))
    except Exception as exc:
        raise ValueError(f"Invalid evaluation timestamp: {at}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = dt.astimezone(timezone.utc) - epoch
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _num_str(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    try:
        f = float(value)
    except Exception:
        return str(value)
    if f.is_integer():
        return str(int(f))
    return repr(f)


class RedisNonceStore:
    def __init__(self, client: RedisClient, key_prefix: str = "cxp:") -> None:
        self.client = client
        self.key_prefix = (
            f"{key_prefix}nonce:" if key_prefix.endswith(":") else f"{key_prefix}:nonce:"
        )

    async def has_and_mark(self, key: str, expires_at_ms: int, now_ms: int) -> bool:
        ttl_ms = max(1, math.ceil(expires_at_ms - now_ms))
        reply = await self.client.command(
            ["SET", f"{self.key_prefix}{key}", "1", "PX", str(ttl_ms), "NX"]
        )
        if reply == "OK":
            return False
        if reply is None:
            return True
        raise RuntimeError(f"Unexpected Redis SET NX reply: {reply!r}")


class RedisVelocityTracker:
    def __init__(self, client: RedisClient, key_prefix: str = "cxp:") -> None:
        self.client = client
        self.key_prefix = (
            f"{key_prefix}velocity:"
            if key_prefix.endswith(":")
            else f"{key_prefix}:velocity:"
        )

    async def check_and_reserve(
        self,
        bucket_key: str,
        amount_usd: float,
        window_seconds: int,
        max_window_spend_usd: float,
        max_calls_per_window: int,
        now_ms: int,
    ) -> dict[str, Any]:
        member = f"{now_ms}|{_num_str(amount_usd)}|{secrets.token_hex(6)}"
        reply = await self.client.command(
            [
                "EVAL",
                _VELOCITY_LUA,
                "1",
                f"{self.key_prefix}{bucket_key}",
                str(now_ms),
                str(int(window_seconds * 1000)),
                _num_str(amount_usd),
                _num_str(max_window_spend_usd),
                str(max_calls_per_window),
                member,
            ]
        )
        if not isinstance(reply, list) or len(reply) < 4:
            raise RuntimeError("Redis velocity EVAL returned an unexpected reply")
        allowed = int(reply[0]) == 1
        reason_raw = "" if reply[1] is None else str(reply[1])
        current_spend = float(reply[2])
        current_calls = int(float(reply[3]))
        if not allowed and reason_raw not in (
            "velocity_call_cap_exceeded",
            "velocity_spend_cap_exceeded",
        ):
            raise RuntimeError(f"Redis velocity EVAL returned unexpected reason: {reason_raw}")
        out: dict[str, Any] = {"allowed": allowed}
        if not allowed:
            out["reason"] = reason_raw
        out["currentSpendUsd"] = current_spend
        out["currentCalls"] = current_calls
        return out


def _parse_reserve_reply(reply: Any, fallback_id: str) -> dict[str, Any]:
    if not isinstance(reply, list) or len(reply) == 0:
        return {"outcome": "unknown", "creation": "unknown"}
    try:
        code = int(reply[0])
    except Exception:
        return {"outcome": "unknown", "creation": "unknown"}
    if code == 0:
        return {"outcome": "exhausted", "limit_ids": [str(x) for x in reply[1:]]}
    if code == 1:
        return {"outcome": "available"}
    if code == 2:
        rid = str(reply[1]) if len(reply) > 1 and reply[1] is not None else fallback_id
        return {"outcome": "available", "reservation_id": rid}
    return {"outcome": "unknown", "creation": "unknown"}


class RedisToolGateStore:
    def __init__(self, client: RedisClient, key_prefix: str = "cxp:") -> None:
        self.client = client
        self.key_prefix = (
            f"{key_prefix}tg:" if key_prefix.endswith(":") else f"{key_prefix}:tg:"
        )

    async def check_and_reserve(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            now_ms = _parse_at_ms(request["evaluation_time"])
            create = bool(request.get("create_reservation"))
            reservation_id = f"res-{secrets.token_hex(9)}" if create else ""
            expires_ms = now_ms + max(1, math.ceil(request["reservation_ttl"] * 1000))
            limits = request.get("limits") or []
            args: list[str] = [
                "EVAL",
                _RESERVE_LUA,
                "0",
                self.key_prefix,
                str(now_ms),
                "1" if create else "0",
                reservation_id,
                str(expires_ms),
                str(len(limits)),
            ]
            for lim in limits:
                args.extend(
                    [
                        str(lim["id"]),
                        _num_str(lim["limit"]),
                        _num_str(lim["requested_amount"]),
                        _num_str(lim["committed"]),
                        _num_str(lim["reserved"]),
                    ]
                )
            reply = await self.client.command(args)
            return _parse_reserve_reply(reply, reservation_id)
        except Exception:
            return {"outcome": "unknown", "creation": "unknown"}

    async def release_reservation(self, reservation_id: str, at: str) -> dict[str, Any]:
        try:
            reply = await self.client.command(
                [
                    "EVAL",
                    _RELEASE_LUA,
                    "0",
                    self.key_prefix,
                    reservation_id,
                    str(_parse_at_ms(at)),
                ]
            )
            return {"confirmed": int(reply) == 1}
        except Exception:
            return {"confirmed": False}

    async def commit_reservation(self, reservation_id: str, at: str | None = None) -> None:
        try:
            await self.client.command(
                ["EVAL", _COMMIT_LUA, "0", self.key_prefix, reservation_id]
            )
        except Exception:
            pass

    async def mark_proof(self, proof_id: str, at: str | None = None) -> dict[str, Any]:
        try:
            reply = await self.client.command(
                ["SET", f"{self.key_prefix}proof:{proof_id}", "1", "NX"]
            )
        except Exception:
            return {"outcome": "unknown"}
        if reply == "OK":
            return {"outcome": "marked"}
        if reply is None:
            return {"outcome": "already_consumed"}
        return {"outcome": "failure"}


def create_redis_stores(
    options: dict[str, Any] | None = None, **kwargs: Any
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if options:
        merged.update(options)
    merged.update(kwargs)
    client = RedisClient(merged)
    key_prefix = _opt_get(merged, "keyPrefix", "key_prefix", default="cxp:")
    return {
        "client": client,
        "nonceStore": RedisNonceStore(client, key_prefix),
        "velocityTracker": RedisVelocityTracker(client, key_prefix),
        "toolGateStore": RedisToolGateStore(client, key_prefix),
        "close": client.close,
    }


# ---------------------------------------------------------------------------
# Minimal PostgreSQL v3 wire-protocol client
# ---------------------------------------------------------------------------

_PROTOCOL_V3 = 196608
_PG_MAX_FRAME_BYTES = 64 * 1024 * 1024


class PgError(Exception):
    pass


def _pg_cstring(value: str) -> bytes:
    return value.encode("utf-8") + b"\x00"


def _pg_message(type_byte: bytes, payload: bytes) -> bytes:
    return type_byte + (len(payload) + 4).to_bytes(4, "big") + payload


def _pg_read_cstring(buf: bytes, offset: int) -> tuple[str, int]:
    end = buf.find(b"\x00", offset)
    if end == -1:
        raise RuntimeError("Unterminated PostgreSQL cstring")
    return buf[offset:end].decode("utf-8"), end + 1


def _pg_parse_error(payload: bytes) -> PgError:
    offset = 0
    severity = "ERROR"
    code = ""
    message = ""
    while offset < len(payload):
        field_type = payload[offset]
        offset += 1
        if field_type == 0:
            break
        value, offset = _pg_read_cstring(payload, offset)
        if field_type == ord("S"):
            severity = value
        elif field_type == ord("C"):
            code = value
        elif field_type == ord("M"):
            message = value
    return PgError(f"PostgreSQL {severity} {code}: {message}".strip())


def _pg_parse_scram_attrs(message: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in message.split(","):
        eq = part.find("=")
        if eq > 0:
            out[part[:eq]] = part[eq + 1 :]
    return out


def _schema_prefix(schema: str | None) -> str:
    if not schema:
        return ""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", schema):
        raise ValueError(f"Invalid PostgreSQL schema identifier: {schema}")
    return f'"{schema}".'


class PgClient:
    """Async PostgreSQL v3 client supporting trust/cleartext/MD5/SCRAM-SHA-256 and TLS."""

    def __init__(self, options: dict[str, Any] | None = None, **kwargs: Any) -> None:
        merged: dict[str, Any] = {}
        if options:
            merged.update(options)
        merged.update(kwargs)
        self.options = merged
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._buffer = bytearray()
        self._ready = False
        self._closed = False
        self._connect_lock = asyncio.Lock()
        self._lock = asyncio.Lock()
        self._scram: dict[str, Any] | None = None
        self._scram_final_ok = False

    def _resolve_endpoint(self) -> dict[str, Any]:
        o = self.options
        host = _opt_get(o, "host", default="127.0.0.1")
        port = int(_opt_get(o, "port", default=5432))
        user = _opt_get(
            o, "user", default=os.environ.get("PGUSER") or os.environ.get("USER") or "postgres"
        )
        database = _opt_get(o, "database", default=user)
        password = _opt_get(o, "password", default=os.environ.get("PGPASSWORD") or "")
        ssl_opt = o.get("ssl")
        if ssl_opt is None:
            ssl_opt = False
        conn = _opt_get(o, "connectionString", "connection_string")
        if conn:
            parts = urlsplit(str(conn))
            if parts.scheme not in ("postgres", "postgresql"):
                raise ValueError(f"Unsupported PostgreSQL URL protocol: {parts.scheme}:")
            host = parts.hostname or host
            if parts.port:
                port = parts.port
            if parts.username:
                user = unquote(parts.username)
            if parts.path and parts.path != "/":
                database = unquote(parts.path[1:])
            if parts.password:
                password = unquote(parts.password)
            sslmode = None
            for kv in (parts.query or "").split("&"):
                if kv.startswith("sslmode="):
                    sslmode = unquote(kv.split("=", 1)[1])
            if o.get("ssl") is None and sslmode is not None and sslmode != "disable":
                ssl_opt = (
                    True
                    if sslmode in ("verify-full", "verify-ca")
                    else {"rejectUnauthorized": False}
                )
        return {
            "host": host,
            "port": port,
            "user": user,
            "database": database,
            "password": password,
            "ssl": ssl_opt,
        }

    def _drop_connection(self) -> None:
        self._ready = False
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass

    async def _read_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            assert self._reader is not None
            chunk = await self._reader.read(65536)
            if not chunk:
                raise RuntimeError("PostgreSQL connection closed")
            self._buffer.extend(chunk)
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        return out

    async def _read_message(self) -> tuple[str, bytes]:
        header = await self._read_exact(5)
        type_ch = chr(header[0])
        length = int.from_bytes(header[1:5], "big")
        if length < 4 or length > _PG_MAX_FRAME_BYTES:
            raise RuntimeError(f"Invalid PostgreSQL frame length: {length}")
        payload = await self._read_exact(length - 4)
        return type_ch, payload

    def _write_bytes(self, data: bytes) -> None:
        if self._writer is None:
            raise RuntimeError("PostgreSQL socket is not connected")
        self._writer.write(data)

    def _write_message(self, type_byte: bytes, payload: bytes) -> None:
        self._write_bytes(_pg_message(type_byte, payload))

    async def _handle_auth(self, payload: bytes) -> None:
        if len(payload) < 4:
            raise RuntimeError("Truncated PostgreSQL authentication frame")
        subtype = int.from_bytes(payload[:4], "big")
        endpoint = self._resolve_endpoint()
        if subtype == 0:
            return
        if subtype == 3:
            self._write_message(b"p", _pg_cstring(str(endpoint["password"])))
            await self._drain()
            return
        if subtype == 5:
            if len(payload) < 8:
                raise RuntimeError("Truncated PostgreSQL MD5 salt")
            salt = payload[4:8]
            inner = hashlib.md5(
                f"{endpoint['password']}{endpoint['user']}".encode("utf-8")
            ).hexdigest()
            outer = hashlib.md5(inner.encode("utf-8") + salt).hexdigest()
            self._write_message(b"p", _pg_cstring(f"md5{outer}"))
            await self._drain()
            return
        if subtype == 10:
            mechanisms = [
                m for m in payload[4:].decode("utf-8").split("\x00") if len(m) > 0
            ]
            if "SCRAM-SHA-256" not in mechanisms:
                raise RuntimeError(
                    "PostgreSQL SCRAM-SHA-256 unavailable; server offered: "
                    + ", ".join(mechanisms)
                )
            client_nonce = base64.b64encode(os.urandom(18)).decode("ascii")
            escaped_user = str(endpoint["user"]).replace("=", "=3D").replace(",", "=2C")
            client_first_bare = f"n={escaped_user},r={client_nonce}"
            self._scram = {
                "clientFirstBare": client_first_bare,
                "clientNonce": client_nonce,
            }
            client_first = f"n,,{client_first_bare}"
            cf_bytes = client_first.encode("utf-8")
            sasl_payload = (
                _pg_cstring("SCRAM-SHA-256")
                + len(cf_bytes).to_bytes(4, "big")
                + cf_bytes
            )
            self._write_message(b"p", sasl_payload)
            await self._drain()
            return
        if subtype == 11:
            if not self._scram:
                raise RuntimeError(
                    "PostgreSQL SCRAM continue received before initial response"
                )
            server_first = payload[4:].decode("utf-8")
            attrs = _pg_parse_scram_attrs(server_first)
            combined_nonce = attrs.get("r", "")
            salt_b64 = attrs.get("s")
            iter_raw = attrs.get("i")
            client_nonce = self._scram["clientNonce"]
            if (
                not combined_nonce.startswith(client_nonce)
                or len(combined_nonce) <= len(client_nonce)
                or not salt_b64
                or not iter_raw
            ):
                raise RuntimeError("PostgreSQL SCRAM server-first message is invalid")
            try:
                iterations = int(iter_raw, 10)
            except ValueError as exc:
                raise RuntimeError("PostgreSQL SCRAM iteration count is invalid") from exc
            if iterations < 1 or iterations > 1_000_000:
                raise RuntimeError("PostgreSQL SCRAM iteration count is invalid")
            salted = hashlib.pbkdf2_hmac(
                "sha256",
                str(endpoint["password"]).encode("utf-8"),
                base64.b64decode(salt_b64),
                iterations,
                dklen=32,
            )
            client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
            stored_key = hashlib.sha256(client_key).digest()
            without_proof = f"c=biws,r={combined_nonce}"
            auth_message = f"{self._scram['clientFirstBare']},{server_first},{without_proof}"
            client_sig = hmac.new(
                stored_key, auth_message.encode("utf-8"), hashlib.sha256
            ).digest()
            proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
            server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
            self._scram["expectedServerSignature"] = hmac.new(
                server_key, auth_message.encode("utf-8"), hashlib.sha256
            ).digest()
            client_final = f"{without_proof},p={base64.b64encode(proof).decode('ascii')}"
            self._write_message(b"p", client_final.encode("utf-8"))
            await self._drain()
            return
        if subtype == 12:
            if not self._scram:
                raise RuntimeError(
                    "PostgreSQL SCRAM final received before initial response"
                )
            server_final = payload[4:].decode("utf-8")
            attrs = _pg_parse_scram_attrs(server_final)
            if attrs.get("e"):
                raise RuntimeError(
                    f"PostgreSQL SCRAM authentication failed: {attrs['e']}"
                )
            expected = self._scram.get("expectedServerSignature")
            if not expected or not attrs.get("v"):
                raise RuntimeError("PostgreSQL SCRAM server signature missing")
            try:
                actual = base64.b64decode(attrs["v"], validate=True)
            except Exception as exc:
                raise RuntimeError("PostgreSQL SCRAM server signature invalid") from exc
            if not hmac.compare_digest(actual, expected):
                raise RuntimeError("PostgreSQL SCRAM server signature mismatch")
            self._scram_final_ok = True
            return
        raise RuntimeError(f"Unsupported PostgreSQL authentication method: {subtype}")

    async def _drain(self) -> None:
        if self._writer is None:
            raise RuntimeError("PostgreSQL socket is not connected")
        await self._writer.drain()

    async def _open_socket(self) -> None:
        endpoint = self._resolve_endpoint()
        timeout = _opt_get(
            self.options, "connectTimeoutMs", "connect_timeout_ms", default=5000
        ) / 1000.0

        async def _connect():
            reader, writer = await asyncio.open_connection(
                endpoint["host"], endpoint["port"]
            )
            return reader, writer

        try:
            reader, writer = await asyncio.wait_for(_connect(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                f"PostgreSQL connect timed out after {int(timeout * 1000)} ms"
            ) from exc
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
        except Exception:
            pass

        if endpoint["ssl"]:
            tls_opts = endpoint["ssl"] if isinstance(endpoint["ssl"], dict) else {}
            request = (8).to_bytes(4, "big") + (80877103).to_bytes(4, "big")
            writer.write(request)
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout)
                reply = await asyncio.wait_for(reader.readexactly(1), timeout=timeout)
            except asyncio.TimeoutError as exc:
                try:
                    writer.close()
                except Exception:
                    pass
                raise RuntimeError("PostgreSQL SSL negotiation timed out") from exc
            if reply != b"S":
                try:
                    writer.close()
                except Exception:
                    pass
                raise RuntimeError("PostgreSQL server refused TLS (SSLRequest)")
            reject = tls_opts.get(
                "rejectUnauthorized", tls_opts.get("reject_unauthorized", True)
            )
            if reject is False:
                ssl_ctx = ssl._create_unverified_context()
            else:
                ssl_ctx = ssl.create_default_context()
                ca = tls_opts.get("ca")
                if ca is not None:
                    if isinstance(ca, (bytes, bytearray)):
                        ssl_ctx.load_verify_locations(cadata=bytes(ca).decode("utf-8"))
                    else:
                        ssl_ctx.load_verify_locations(cafile=str(ca))
            servername = tls_opts.get("servername") or endpoint["host"]
            try:
                await asyncio.wait_for(
                    writer.start_tls(ssl_ctx, server_hostname=servername), timeout=timeout
                )
            except asyncio.TimeoutError as exc:
                try:
                    writer.close()
                except Exception:
                    pass
                raise RuntimeError(
                    f"PostgreSQL TLS handshake timed out after {int(timeout * 1000)} ms"
                ) from exc
        self._reader = reader
        self._writer = writer
        self._buffer = bytearray()
        self._scram = None
        self._scram_final_ok = False

    def _encode_startup(self, params: list[tuple[str, str]]) -> bytes:
        body = _PROTOCOL_V3.to_bytes(4, "big")
        for key, value in params:
            body += _pg_cstring(key) + _pg_cstring(value)
        body += b"\x00"
        return (len(body) + 4).to_bytes(4, "big") + body

    async def _startup(self) -> None:
        endpoint = self._resolve_endpoint()
        timeout = _opt_get(
            self.options, "connectTimeoutMs", "connect_timeout_ms", default=5000
        ) / 1000.0
        await self._open_socket()
        assert self._writer is not None
        startup = self._encode_startup(
            [
                ("user", str(endpoint["user"])),
                ("database", str(endpoint["database"])),
                ("client_encoding", "UTF8"),
                ("application_name", "cxp-gate-store"),
            ]
        )
        self._writer.write(startup)
        await self._drain()
        try:
            while True:
                type_ch, payload = await asyncio.wait_for(
                    self._read_message(), timeout=timeout
                )
                if type_ch == "E":
                    raise _pg_parse_error(payload)
                if type_ch == "R":
                    await self._handle_auth(payload)
                    continue
                if type_ch == "Z":
                    if self._scram is not None and not self._scram_final_ok:
                        raise RuntimeError(
                            "PostgreSQL SCRAM authentication did not complete mutual verification"
                        )
                    break
                # ParameterStatus, BackendKeyData, NoticeResponse are ignored.
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                f"PostgreSQL startup timed out after {int(timeout * 1000)} ms"
            ) from exc
        self._ready = True

    async def _round_trip(
        self, sql: str, params: list[str] | tuple[str, ...] | None = None
    ) -> dict[str, Any]:
        if self._writer is None or self._writer.is_closing() or not self._ready:
            raise RuntimeError("PostgreSQL connection is not ready")
        params = list(params or [])
        timeout = _opt_get(
            self.options, "queryTimeoutMs", "query_timeout_ms", default=10000
        ) / 1000.0
        parse_payload = _pg_cstring("") + _pg_cstring(sql) + b"\x00\x00"
        bind_parts = bytearray(_pg_cstring("") + _pg_cstring("") + b"\x00\x00")
        bind_parts += len(params).to_bytes(2, "big")
        for param in params:
            raw = str(param).encode("utf-8")
            bind_parts += len(raw).to_bytes(4, "big")
            bind_parts += raw
        bind_parts += b"\x00\x00"
        describe_payload = b"P" + _pg_cstring("")
        execute_payload = _pg_cstring("") + b"\x00\x00\x00\x00"
        packet = (
            _pg_message(b"P", parse_payload)
            + _pg_message(b"B", bytes(bind_parts))
            + _pg_message(b"D", describe_payload)
            + _pg_message(b"E", execute_payload)
            + _pg_message(b"S", b"")
        )
        self._writer.write(packet)
        await self._drain()
        rows: list[list[str | None]] = []
        command_tag = ""
        error: PgError | None = None
        try:
            while True:
                type_ch, payload = await asyncio.wait_for(
                    self._read_message(), timeout=timeout
                )
                if type_ch == "D":
                    if len(payload) < 2:
                        raise RuntimeError("Truncated PostgreSQL DataRow")
                    count = int.from_bytes(payload[0:2], "big")
                    offset = 2
                    row: list[str | None] = []
                    for _ in range(count):
                        if offset + 4 > len(payload):
                            raise RuntimeError("Truncated PostgreSQL DataRow column length")
                        length = int.from_bytes(
                            payload[offset : offset + 4], "big", signed=True
                        )
                        offset += 4
                        if length == -1:
                            row.append(None)
                        else:
                            if length < 0 or offset + length > len(payload):
                                raise RuntimeError("Invalid PostgreSQL DataRow column length")
                            row.append(
                                payload[offset : offset + length].decode("utf-8")
                            )
                            offset += length
                    rows.append(row)
                elif type_ch == "C":
                    command_tag, _ = _pg_read_cstring(payload, 0)
                elif type_ch == "E":
                    error = _pg_parse_error(payload)
                elif type_ch == "Z":
                    break
        except asyncio.TimeoutError as exc:
            self._drop_connection()
            raise RuntimeError(
                f"PostgreSQL query timed out after {int(timeout * 1000)} ms"
            ) from exc
        except Exception:
            self._drop_connection()
            raise
        if error is not None:
            raise error
        return {"rows": rows, "commandTag": command_tag}

    async def connect_and_init(self) -> None:
        if self._closed:
            raise RuntimeError("PostgreSQL client is closed")
        if self._ready and self._writer is not None and not self._writer.is_closing():
            return
        async with self._connect_lock:
            if self._ready and self._writer is not None and not self._writer.is_closing():
                return
            if self._closed:
                raise RuntimeError("PostgreSQL client is closed")
            try:
                await self._startup()
                init_schema = _opt_get(
                    self.options, "initSchema", "init_schema", default=True
                )
                if init_schema is not False:
                    ns = _schema_prefix(_opt_get(self.options, "schema"))
                    ddl = [
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_nonces (nonce_key text PRIMARY KEY, expires_at_ms bigint NOT NULL)",
                        f"CREATE INDEX IF NOT EXISTS cxp_nonces_expires_idx ON {ns}cxp_nonces (expires_at_ms)",
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_velocity_events (id bigserial PRIMARY KEY, bucket_key text NOT NULL, ts_ms bigint NOT NULL, amount_usd double precision NOT NULL)",
                        f"CREATE INDEX IF NOT EXISTS cxp_velocity_bucket_ts_idx ON {ns}cxp_velocity_events (bucket_key, ts_ms)",
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_tg_windows (limit_id text PRIMARY KEY, committed double precision NOT NULL, reserved double precision NOT NULL)",
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_tg_reservations (reservation_id text PRIMARY KEY, created_ms bigint NOT NULL, expires_ms bigint NOT NULL)",
                        f"CREATE INDEX IF NOT EXISTS cxp_tg_reservations_expires_idx ON {ns}cxp_tg_reservations (expires_ms)",
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_tg_reservation_limits (reservation_id text NOT NULL, limit_id text NOT NULL, requested_amount double precision NOT NULL, PRIMARY KEY (reservation_id, limit_id))",
                        f"CREATE TABLE IF NOT EXISTS {ns}cxp_tg_proofs (proof_id text PRIMARY KEY)",
                    ]
                    for sql in ddl:
                        await self._round_trip(sql, [])
            except Exception:
                self._ready = False
                writer = self._writer
                self._writer = None
                self._reader = None
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass
                raise

    async def query(
        self, sql: str, params: list[str] | tuple[str, ...] | None = None
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("PostgreSQL client is closed")
        async with self._lock:
            await self.connect_and_init()
            return await self._round_trip(sql, params)

    async def transaction(self, fn: Any) -> Any:
        if self._closed:
            raise RuntimeError("PostgreSQL client is closed")
        async with self._lock:
            await self.connect_and_init()

            async def q(
                sql: str, params: list[str] | tuple[str, ...] | None = None
            ) -> dict[str, Any]:
                return await self._round_trip(sql, params)

            await q("BEGIN")
            try:
                result = await fn(q)
                await q("COMMIT")
                return result
            except BaseException:
                try:
                    await q("ROLLBACK")
                except Exception:
                    pass
                raise

    async def close(self) -> None:
        self._closed = True
        self._ready = False
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# PostgreSQL stores: atomic nonce, velocity and tool-gate reservations
# ---------------------------------------------------------------------------


class PostgresNonceStore:
    def __init__(self, client: PgClient, schema: str | None = None) -> None:
        self.client = client
        self.ns = _schema_prefix(schema)

    async def has_and_mark(self, key: str, expires_at_ms: int, now_ms: int) -> bool:
        result = await self.client.query(
            f"INSERT INTO {self.ns}cxp_nonces AS n (nonce_key, expires_at_ms) VALUES ($1, $2) "
            "ON CONFLICT (nonce_key) DO UPDATE SET expires_at_ms = EXCLUDED.expires_at_ms "
            "WHERE n.expires_at_ms <= $3 RETURNING 1",
            [key, str(math.ceil(expires_at_ms)), str(math.floor(now_ms))],
        )
        return len(result["rows"]) == 0


class PostgresVelocityTracker:
    def __init__(self, client: PgClient, schema: str | None = None) -> None:
        self.client = client
        self.ns = _schema_prefix(schema)

    async def check_and_reserve(
        self,
        bucket_key: str,
        amount_usd: float,
        window_seconds: int,
        max_window_spend_usd: float,
        max_calls_per_window: int,
        now_ms: int,
    ) -> dict[str, Any]:
        cutoff = now_ms - window_seconds * 1000

        async def _tx(q: Any) -> dict[str, Any]:
            await q(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [bucket_key]
            )
            await q(
                f"DELETE FROM {self.ns}cxp_velocity_events WHERE bucket_key = $1 AND ts_ms <= $2",
                [bucket_key, str(cutoff)],
            )
            totals = await q(
                f"SELECT COALESCE(SUM(amount_usd), 0)::text AS spend, COUNT(*)::text AS calls "
                f"FROM {self.ns}cxp_velocity_events WHERE bucket_key = $1 AND ts_ms > $2",
                [bucket_key, str(cutoff)],
            )
            row = totals["rows"][0] if totals["rows"] else ["0", "0"]
            current_spend = float(row[0] if row[0] is not None else "0")
            current_calls = int(float(row[1] if row[1] is not None else "0"))
            if current_calls + 1 > max_calls_per_window:
                return {
                    "allowed": False,
                    "reason": "velocity_call_cap_exceeded",
                    "currentSpendUsd": current_spend,
                    "currentCalls": current_calls,
                }
            if current_spend + amount_usd > max_window_spend_usd + 1e-9:
                return {
                    "allowed": False,
                    "reason": "velocity_spend_cap_exceeded",
                    "currentSpendUsd": current_spend,
                    "currentCalls": current_calls,
                }
            await q(
                f"INSERT INTO {self.ns}cxp_velocity_events (bucket_key, ts_ms, amount_usd) VALUES ($1, $2, $3)",
                [bucket_key, str(now_ms), str(amount_usd)],
            )
            return {
                "allowed": True,
                "currentSpendUsd": current_spend + amount_usd,
                "currentCalls": current_calls + 1,
            }

        return await self.client.transaction(_tx)


class PostgresToolGateStore:
    def __init__(self, client: PgClient, schema: str | None = None) -> None:
        self.client = client
        self.ns = _schema_prefix(schema)

    async def _apply_reservation(
        self, q: Any, reservation_id: str, as_commit: bool
    ) -> bool:
        limits = await q(
            f"SELECT limit_id, requested_amount::text FROM {self.ns}cxp_tg_reservation_limits WHERE reservation_id = $1",
            [reservation_id],
        )
        if len(limits["rows"]) == 0:
            return False
        for row in limits["rows"]:
            lid = str(row[0] if row[0] is not None else "")
            amt = float(row[1] if row[1] is not None else "0")
            if as_commit:
                await q(
                    f"UPDATE {self.ns}cxp_tg_windows "
                    "SET reserved = GREATEST(0, reserved - $2::double precision), "
                    "committed = committed + $2::double precision WHERE limit_id = $1",
                    [lid, str(amt)],
                )
            else:
                await q(
                    f"UPDATE {self.ns}cxp_tg_windows "
                    "SET reserved = GREATEST(0, reserved - $2::double precision) WHERE limit_id = $1",
                    [lid, str(amt)],
                )
        await q(
            f"DELETE FROM {self.ns}cxp_tg_reservation_limits WHERE reservation_id = $1",
            [reservation_id],
        )
        await q(
            f"DELETE FROM {self.ns}cxp_tg_reservations WHERE reservation_id = $1",
            [reservation_id],
        )
        return True

    async def _sweep_expired(self, q: Any, now_ms: int) -> None:
        expired = await q(
            f"SELECT reservation_id FROM {self.ns}cxp_tg_reservations WHERE expires_ms <= $1",
            [str(now_ms)],
        )
        for row in expired["rows"]:
            await self._apply_reservation(
                q, str(row[0] if row[0] is not None else ""), True
            )

    async def check_and_reserve(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            now_ms = _parse_at_ms(request["evaluation_time"])
        except Exception:
            return {"outcome": "unknown", "creation": "unknown"}

        async def _tx(q: Any) -> dict[str, Any]:
            await q(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                ["cxp:toolgate"],
            )
            await self._sweep_expired(q, now_ms)
            exhausted: list[str] = []
            seeds: list[dict[str, Any]] = []
            for lim in request.get("limits") or []:
                found = await q(
                    f"SELECT committed::text, reserved::text FROM {self.ns}cxp_tg_windows WHERE limit_id = $1",
                    [lim["id"]],
                )
                committed = lim["committed"]
                reserved = lim["reserved"]
                exists = False
                if len(found["rows"]) > 0:
                    row = found["rows"][0]
                    committed = float(row[0] if row[0] is not None else "0")
                    reserved = float(row[1] if row[1] is not None else "0")
                    exists = True
                seeds.append(
                    {
                        "lid": lim["id"],
                        "committed": committed,
                        "reserved": reserved,
                        "requested": lim["requested_amount"],
                        "exists": exists,
                    }
                )
                if committed + reserved + lim["requested_amount"] > lim["limit"]:
                    exhausted.append(lim["id"])
            if len(exhausted) > 0:
                return {"outcome": "exhausted", "limit_ids": exhausted}
            if not request.get("create_reservation"):
                return {"outcome": "available"}
            reservation_id = f"res-{secrets.token_hex(9)}"
            expires_ms = now_ms + max(1, math.ceil(request["reservation_ttl"] * 1000))
            for seed in seeds:
                if seed["exists"]:
                    await q(
                        f"UPDATE {self.ns}cxp_tg_windows "
                        "SET reserved = reserved + $2::double precision WHERE limit_id = $1",
                        [seed["lid"], str(seed["requested"])],
                    )
                else:
                    await q(
                        f"INSERT INTO {self.ns}cxp_tg_windows (limit_id, committed, reserved) VALUES ($1, $2, $3) "
                        "ON CONFLICT (limit_id) DO UPDATE SET reserved = cxp_tg_windows.reserved + $4::double precision",
                        [
                            seed["lid"],
                            str(seed["committed"]),
                            str(seed["reserved"] + seed["requested"]),
                            str(seed["requested"]),
                        ],
                    )
            await q(
                f"INSERT INTO {self.ns}cxp_tg_reservations (reservation_id, created_ms, expires_ms) VALUES ($1, $2, $3)",
                [reservation_id, str(now_ms), str(expires_ms)],
            )
            for seed in seeds:
                await q(
                    f"INSERT INTO {self.ns}cxp_tg_reservation_limits (reservation_id, limit_id, requested_amount) VALUES ($1, $2, $3)",
                    [reservation_id, seed["lid"], str(seed["requested"])],
                )
            return {"outcome": "available", "reservation_id": reservation_id}

        try:
            return await self.client.transaction(_tx)
        except Exception:
            return {"outcome": "unknown", "creation": "unknown"}

    async def release_reservation(
        self, reservation_id: str, at: str
    ) -> dict[str, Any]:
        try:
            now_ms = _parse_at_ms(at)
        except Exception:
            return {"confirmed": False}

        async def _tx(q: Any) -> dict[str, Any]:
            await q(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                ["cxp:toolgate"],
            )
            found = await q(
                f"SELECT expires_ms::text FROM {self.ns}cxp_tg_reservations WHERE reservation_id = $1",
                [reservation_id],
            )
            if len(found["rows"]) == 0:
                return {"confirmed": False}
            expires_ms = float(
                found["rows"][0][0] if found["rows"][0][0] is not None else "0"
            )
            as_commit = expires_ms <= now_ms
            await self._apply_reservation(q, reservation_id, as_commit)
            return {"confirmed": not as_commit}

        try:
            return await self.client.transaction(_tx)
        except Exception:
            return {"confirmed": False}

    async def commit_reservation(
        self, reservation_id: str, at: str | None = None
    ) -> None:
        async def _tx(q: Any) -> None:
            await q(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                ["cxp:toolgate"],
            )
            await self._apply_reservation(q, reservation_id, True)

        try:
            await self.client.transaction(_tx)
        except Exception:
            pass

    async def mark_proof(
        self, proof_id: str, at: str | None = None
    ) -> dict[str, Any]:
        try:
            result = await self.client.query(
                f"INSERT INTO {self.ns}cxp_tg_proofs (proof_id) VALUES ($1) "
                "ON CONFLICT (proof_id) DO NOTHING RETURNING 1",
                [proof_id],
            )
            return (
                {"outcome": "marked"}
                if len(result["rows"]) > 0
                else {"outcome": "already_consumed"}
            )
        except Exception:
            return {"outcome": "unknown"}


def create_postgres_stores(
    options: dict[str, Any] | None = None, **kwargs: Any
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if options:
        merged.update(options)
    merged.update(kwargs)
    schema = _opt_get(merged, "schema")
    if schema is not None:
        _schema_prefix(schema)
    client = PgClient(merged)
    return {
        "client": client,
        "nonceStore": PostgresNonceStore(client, schema),
        "velocityTracker": PostgresVelocityTracker(client, schema),
        "toolGateStore": PostgresToolGateStore(client, schema),
        "close": client.close,
    }
