import asyncio
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cxp_gate.gate_store import (
    create_postgres_stores,
    create_redis_stores,
)


async def read_resp_command(reader: asyncio.StreamReader) -> list[str]:
    line = await reader.readline()
    if not line:
        raise EOFError
    if not line.startswith(b"*"):
        raise ValueError(f"bad RESP command header: {line!r}")
    count = int(line[1:].strip())
    args: list[str] = []
    for _ in range(count):
        hdr = await reader.readline()
        if not hdr.startswith(b"$"):
            raise ValueError(f"bad RESP bulk header: {hdr!r}")
        length = int(hdr[1:].strip())
        data = await reader.readexactly(length)
        await reader.readexactly(2)
        args.append(data.decode("utf-8"))
    return args


def enc_bulk(value: str) -> bytes:
    raw = value.encode("utf-8")
    return f"${len(raw)}\r\n".encode() + raw + b"\r\n"


def enc_array(items: list[bytes]) -> bytes:
    return f"*{len(items)}\r\n".encode() + b"".join(items)


def enc_int(value: int) -> bytes:
    return f":{value}\r\n".encode()


class FakeRedis:
    def __init__(self) -> None:
        self.strings: dict[str, float] = {}
        self.velocity: dict[str, list[dict]] = {}
        self.windows: dict[str, dict[str, float]] = {}
        self.reservations: dict[str, dict] = {}
        self.seen: list[list[str]] = []

    def reply(self, args: list[str]) -> bytes:
        cmd = args[0].upper()
        if cmd in ("AUTH", "SELECT"):
            return b"+OK\r\n"
        if cmd == "SET":
            key = args[1]
            has_px = "PX" in args
            ttl = float(args[args.index("PX") + 1]) if has_px else float("inf")
            now = time.time() * 1000
            existing = self.strings.get(key)
            if existing is not None and existing > now and "NX" in args:
                return b"$-1\r\n"
            self.strings[key] = now + ttl
            return b"+OK\r\n"
        if cmd == "EVAL":
            script = args[1]
            if "local limitCount" in script:
                return self._reserve(args)
            if "asCommit" in script or "rkey" in script:
                return self._release_or_commit(script, args)
            return self._velocity(args)
        return b"-ERR unknown command\r\n"

    def _reserve(self, args: list[str]) -> bytes:
        prefix = args[3]
        now_ms = float(args[4])
        create = args[5] == "1"
        rid = args[6]
        expires_ms = float(args[7])
        limit_count = int(args[8])
        for erid, rec in list(self.reservations.items()):
            if rec["expiresMs"] <= now_ms:
                for lid, amt in rec["limits"].items():
                    w = self.windows.get(lid)
                    if w is not None:
                        w["reserved"] = max(0.0, w["reserved"] - amt)
                        w["committed"] += amt
                del self.reservations[erid]
        parsed = []
        idx = 9
        for _ in range(limit_count):
            parsed.append(
                {
                    "lid": args[idx],
                    "limit": float(args[idx + 1]),
                    "requested": float(args[idx + 2]),
                    "committed": float(args[idx + 3]),
                    "reserved": float(args[idx + 4]),
                }
            )
            idx += 5
        exhausted = []
        for lim in parsed:
            w = self.windows.get(lim["lid"], {"committed": lim["committed"], "reserved": lim["reserved"]})
            if w["committed"] + w["reserved"] + lim["requested"] > lim["limit"]:
                exhausted.append(lim["lid"])
        if exhausted:
            return enc_array([enc_int(0), *[enc_bulk(x) for x in exhausted]])
        if not create:
            return enc_array([enc_int(1)])
        limits: dict[str, float] = {}
        for lim in parsed:
            w = self.windows.get(lim["lid"], {"committed": lim["committed"], "reserved": lim["reserved"]})
            w["reserved"] += lim["requested"]
            self.windows[lim["lid"]] = w
            limits[lim["lid"]] = lim["requested"]
        self.reservations[rid] = {"expiresMs": expires_ms, "limits": limits}
        return enc_array([enc_int(2), enc_bulk(rid)])

    def _release_or_commit(self, script: str, args: list[str]) -> bytes:
        rid = args[4]
        rec = self.reservations.get(rid)
        if rec is None:
            return enc_int(0)
        is_release = "asCommit" in script
        as_commit = rec["expiresMs"] <= float(args[5]) if is_release else True
        for lid, amt in rec["limits"].items():
            w = self.windows.get(lid)
            if w is not None:
                w["reserved"] = max(0.0, w["reserved"] - amt)
                if as_commit:
                    w["committed"] += amt
        del self.reservations[rid]
        return enc_int(1 if is_release and not as_commit else 0)

    def _velocity(self, args: list[str]) -> bytes:
        key = args[3]
        now = float(args[4])
        window_ms = float(args[5])
        amount = float(args[6])
        max_spend = float(args[7])
        max_calls = int(float(args[8]))
        member = args[9]
        cutoff = now - window_ms
        events = [e for e in self.velocity.get(key, []) if e["ts"] > cutoff]
        self.velocity[key] = events
        spend = sum(e["amount"] for e in events)
        calls = len(events)
        if calls + 1 > max_calls:
            return enc_array([enc_int(0), enc_bulk("velocity_call_cap_exceeded"), enc_bulk(str(spend)), enc_bulk(str(calls))])
        if spend + amount > max_spend + 1e-9:
            return enc_array([enc_int(0), enc_bulk("velocity_spend_cap_exceeded"), enc_bulk(str(spend)), enc_bulk(str(calls))])
        events.append({"ts": now, "amount": amount, "member": member})
        return enc_array([enc_int(1), enc_bulk(""), enc_bulk(str(spend + amount)), enc_bulk(str(calls + 1))])


async def start_fake_redis() -> tuple[asyncio.Server, int, FakeRedis]:
    state = FakeRedis()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                args = await read_resp_command(reader)
                state.seen.append(args)
                writer.write(state.reply(args))
                await writer.drain()
        except (EOFError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, state


class RedisStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_auth_select_nonce_and_velocity(self) -> None:
        server, port, state = await start_fake_redis()
        stores = create_redis_stores({"url": f"redis://:s3cret@127.0.0.1:{port}/2", "commandTimeoutMs": 1000})
        second = create_redis_stores(
            {"host": "127.0.0.1", "port": port, "password": "s3cret", "db": 2, "commandTimeoutMs": 1000}
        )
        try:
            now = int(time.time() * 1000)
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertTrue(await stores["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertTrue(await second["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:nonce2", now + 10_000, now))
            short_now = int(time.time() * 1000)
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:short", short_now + 25, short_now))
            await asyncio.sleep(0.04)
            later = int(time.time() * 1000)
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:short", later + 10_000, later))

            bucket = "grant:test"
            t0 = 1_700_000_000_000
            v1 = await stores["velocityTracker"].check_and_reserve(bucket, 60, 60, 100, 2, t0)
            self.assertEqual(v1, {"allowed": True, "currentSpendUsd": 60.0, "currentCalls": 1})
            v2 = await stores["velocityTracker"].check_and_reserve(bucket, 50, 60, 100, 2, t0 + 1)
            self.assertFalse(v2["allowed"])
            self.assertEqual(v2["reason"], "velocity_spend_cap_exceeded")
            self.assertEqual(v2["currentSpendUsd"], 60.0)
            self.assertEqual(v2["currentCalls"], 1)
            v3 = await second["velocityTracker"].check_and_reserve(bucket, 30, 60, 100, 2, t0 + 2)
            self.assertEqual(v3, {"allowed": True, "currentSpendUsd": 90.0, "currentCalls": 2})
            v4 = await stores["velocityTracker"].check_and_reserve(bucket, 0, 60, 100, 2, t0 + 3)
            self.assertFalse(v4["allowed"])
            self.assertEqual(v4["reason"], "velocity_call_cap_exceeded")
            self.assertEqual(v4["currentCalls"], 2)
            v5 = await second["velocityTracker"].check_and_reserve(bucket, 100, 60, 100, 2, t0 + 61_000)
            self.assertEqual(v5, {"allowed": True, "currentSpendUsd": 100.0, "currentCalls": 1})
            self.assertTrue(any(c[0] == "AUTH" and c[1] == "s3cret" for c in state.seen))
            self.assertTrue(any(c[0] == "SELECT" and c[1] == "2" for c in state.seen))
            self.assertTrue(any(c[0] == "SET" and "NX" in c for c in state.seen))
            self.assertTrue(any(c[0] == "EVAL" for c in state.seen))
        finally:
            await stores["close"]()
            await second["close"]()
            server.close()
            await server.wait_closed()

    async def test_tool_gate_store(self) -> None:
        server, port, _ = await start_fake_redis()
        url = f"redis://127.0.0.1:{port}"
        stores = create_redis_stores({"url": url, "commandTimeoutMs": 1000})
        second = create_redis_stores({"url": url, "commandTimeoutMs": 1000})

        def req(at: str, requested: float, create: bool, committed: float = 0, reserved: float = 0, ttl: float = 30, lid: str = "call-60") -> dict:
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

        try:
            t0 = "2026-12-17T00:00:00Z"
            r1 = await stores["toolGateStore"].check_and_reserve(req(t0, 1, True))
            self.assertEqual(r1["outcome"], "available")
            rid1 = r1["reservation_id"]
            over = await second["toolGateStore"].check_and_reserve(req(t0, 2, False))
            self.assertEqual(over, {"outcome": "exhausted", "limit_ids": ["call-60"]})
            self.assertEqual(
                await stores["toolGateStore"].release_reservation(rid1, t0), {"confirmed": True}
            )
            self.assertEqual(
                await stores["toolGateStore"].release_reservation(rid1, t0), {"confirmed": False}
            )
            r2 = await second["toolGateStore"].check_and_reserve(req(t0, 2, True))
            self.assertEqual(r2["outcome"], "available")
            rid2 = r2["reservation_id"]
            await second["toolGateStore"].commit_reservation(rid2, t0)
            self.assertEqual(
                await stores["toolGateStore"].check_and_reserve(req(t0, 1, False)),
                {"outcome": "exhausted", "limit_ids": ["call-60"]},
            )
            t1 = "2026-12-17T00:01:00Z"
            r3 = await stores["toolGateStore"].check_and_reserve(req(t1, 2, True, 0, 0, 1, "call-exp"))
            self.assertEqual(r3["outcome"], "available")
            t2 = "2026-12-17T00:01:02Z"
            self.assertEqual(
                await stores["toolGateStore"].check_and_reserve(req(t2, 1, False, 0, 0, 30, "call-exp")),
                {"outcome": "exhausted", "limit_ids": ["call-exp"]},
            )
            self.assertEqual(await stores["toolGateStore"].mark_proof("proof-1", t0), {"outcome": "marked"})
            self.assertEqual(await second["toolGateStore"].mark_proof("proof-1", t0), {"outcome": "already_consumed"})
        finally:
            await stores["close"]()
            await second["close"]()
            server.close()
            await server.wait_closed()

    async def test_malformed_resp_fails_closed(self) -> None:
        for payload, pattern in [
            (b"$abc\r\n", "Invalid RESP bulk length"),
            (b"$-2\r\n", "Invalid RESP bulk length"),
            (b"*-2\r\n", "Invalid RESP array length"),
            (b"$99999999999999999999\r\n", "Invalid RESP bulk length"),
        ]:
            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await reader.read(1024)
                    writer.write(payload)
                    await writer.drain()
                except Exception:
                    pass
                finally:
                    writer.close()

            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            stores = create_redis_stores({"host": "127.0.0.1", "port": port, "commandTimeoutMs": 500})
            try:
                with self.assertRaisesRegex(Exception, pattern):
                    now = int(time.time() * 1000)
                    await stores["nonceStore"].has_and_mark("malformed:nonce", now + 10_000, now)
            finally:
                await stores["close"]()
                server.close()
                await server.wait_closed()

    async def test_non_ok_set_and_bad_resp_terminator_fail_closed(self) -> None:
        for payload, pattern in [
            (b"+QUEUED\r\n", "Unexpected Redis SET NX reply"),
            (b"$2\r\nOKXX", "Invalid RESP bulk terminator"),
        ]:
            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await reader.read(1024)
                    writer.write(payload)
                    await writer.drain()
                except Exception:
                    pass
                finally:
                    writer.close()

            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            stores = create_redis_stores({"host": "127.0.0.1", "port": port, "commandTimeoutMs": 500})
            try:
                with self.assertRaisesRegex(Exception, pattern):
                    now = int(time.time() * 1000)
                    await stores["nonceStore"].has_and_mark("k", now + 10_000, now)
            finally:
                await stores["close"]()
                server.close()
                await server.wait_closed()


def pg_message(type_byte: bytes, payload: bytes) -> bytes:
    return type_byte + (len(payload) + 4).to_bytes(4, "big") + payload


def pg_cstring(value: str) -> bytes:
    return value.encode("utf-8") + b"\x00"


def pg_read_cstring(data: bytes, offset: int) -> tuple[str, int]:
    end = data.find(b"\x00", offset)
    if end == -1:
        return data[offset:].decode("utf-8"), len(data)
    return data[offset:end].decode("utf-8"), end + 1


def pg_data_row(values: list[str]) -> bytes:
    parts = [len(values).to_bytes(2, "big")]
    for value in values:
        raw = value.encode("utf-8")
        parts.append(len(raw).to_bytes(4, "big"))
        parts.append(raw)
    return pg_message(b"D", b"".join(parts))


def pg_command_complete(tag: str) -> bytes:
    return pg_message(b"C", pg_cstring(tag))


def pg_ready() -> bytes:
    return pg_message(b"Z", b"I")


def pg_error(message: str) -> bytes:
    payload = (
        b"S" + pg_cstring("ERROR")
        + b"V" + pg_cstring("ERROR")
        + b"C" + pg_cstring("XX000")
        + b"M" + pg_cstring(message)
        + b"\x00"
    )
    return pg_message(b"E", payload)


async def pg_read_message(reader: asyncio.StreamReader) -> tuple[str, bytes]:
    header = await reader.readexactly(5)
    type_ch = chr(header[0])
    length = int.from_bytes(header[1:5], "big")
    payload = await reader.readexactly(length - 4)
    return type_ch, payload


class FakePostgres:
    def __init__(self, password: str = "pgpass") -> None:
        self.password = password
        self.nonces: dict[str, float] = {}
        self.velocity: dict[str, list[dict]] = {}
        self.windows: dict[str, dict[str, float]] = {}
        self.reservations: dict[str, dict] = {}
        self.proofs: set[str] = set()
        self.users: list[str] = []
        self.databases: list[str] = []

    async def read_startup(self, reader: asyncio.StreamReader) -> dict[str, str]:
        length_raw = await reader.readexactly(4)
        length = int.from_bytes(length_raw, "big")
        body = await reader.readexactly(length - 4)
        proto = int.from_bytes(body[0:4], "big")
        assert proto == 196608
        params: dict[str, str] = {}
        offset = 4
        while offset < len(body):
            if body[offset] == 0:
                break
            key, offset = pg_read_cstring(body, offset)
            value, offset = pg_read_cstring(body, offset)
            params[key] = value
        return params

    async def scram_auth(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, user: str
    ) -> None:
        writer.write(
            pg_message(b"R", (10).to_bytes(4, "big") + b"SCRAM-SHA-256\x00\x00")
        )
        await writer.drain()
        type_ch, payload = await pg_read_message(reader)
        assert type_ch == "p"
        mech, offset = pg_read_cstring(payload, 0)
        assert mech == "SCRAM-SHA-256"
        cf_len = int.from_bytes(payload[offset : offset + 4], "big")
        offset += 4
        client_first = payload[offset : offset + cf_len].decode("utf-8")
        assert client_first.startswith("n,,")
        client_first_bare = client_first[3:]
        attrs = dict(part.split("=", 1) for part in client_first_bare.split(","))
        client_nonce = attrs["r"]
        server_nonce = base64.b64encode(os.urandom(12)).decode("ascii")
        salt = b"cxp-salt-16byte!"
        iterations = 4096
        server_first = (
            f"r={client_nonce}{server_nonce},s={base64.b64encode(salt).decode('ascii')},i={iterations}"
        )
        writer.write(pg_message(b"R", (11).to_bytes(4, "big") + server_first.encode("utf-8")))
        await writer.drain()
        type_ch, payload = await pg_read_message(reader)
        assert type_ch == "p"
        client_final = payload.decode("utf-8")
        final_attrs = dict(part.split("=", 1) for part in client_final.split(","))
        without_proof = f"c=biws,r={client_nonce}{server_nonce}"
        auth_message = f"{client_first_bare},{server_first},{without_proof}"
        salted = hashlib.pbkdf2_hmac(
            "sha256", self.password.encode("utf-8"), salt, iterations, dklen=32
        )
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_sig = hmac.new(stored_key, auth_message.encode("utf-8"), hashlib.sha256).digest()
        proof = base64.b64decode(final_attrs["p"])
        expected = bytes(a ^ b for a, b in zip(client_key, client_sig))
        if not hmac.compare_digest(proof, expected):
            writer.write(pg_error("SCRAM proof mismatch"))
            await writer.drain()
            return
        server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
        server_sig = hmac.new(server_key, auth_message.encode("utf-8"), hashlib.sha256).digest()
        final_msg = f"v={base64.b64encode(server_sig).decode('ascii')}"
        writer.write(
            pg_message(b"R", (12).to_bytes(4, "big") + final_msg.encode("utf-8"))
            + pg_message(b"R", (0).to_bytes(4, "big"))
            + pg_ready()
        )
        await writer.drain()

    def handle_query(self, sql: str, params: list[str]) -> bytes:
        upper = sql.strip().upper()
        p = params

        def reply(*chunks: bytes) -> bytes:
            return b"".join(chunks) + pg_ready()

        if upper.startswith("CREATE "):
            return reply(pg_command_complete("CREATE TABLE"))
        if upper in ("BEGIN", "COMMIT", "ROLLBACK"):
            return reply(pg_command_complete(upper))
        if upper.startswith("SELECT PG_ADVISORY_XACT_LOCK"):
            return reply(pg_command_complete("SELECT 1"))
        if upper.startswith("SELECT") and "CXP_TG_RESERVATIONS" in upper:
            if "EXPIRES_MS <=" in upper:
                cutoff = float(p[0])
                rows = [
                    pg_data_row([rid])
                    for rid, rec in self.reservations.items()
                    if rec["expiresMs"] <= cutoff
                ]
                return reply(*rows, pg_command_complete(f"SELECT {len(rows)}"))
            rec = self.reservations.get(p[0])
            if rec is not None:
                return reply(
                    pg_data_row([str(rec["expiresMs"])]),
                    pg_command_complete("SELECT 1"),
                )
            return reply(pg_command_complete("SELECT 0"))
        if upper.startswith("SELECT") and "CXP_TG_RESERVATION_LIMITS" in upper:
            rec = self.reservations.get(p[0])
            rows = list(rec["limits"].items()) if rec else []
            return reply(
                *[pg_data_row([lid, str(amt)]) for lid, amt in rows],
                pg_command_complete(f"SELECT {len(rows)}"),
            )
        if upper.startswith("SELECT") and "CXP_TG_WINDOWS" in upper:
            w = self.windows.get(p[0])
            if w is not None:
                return reply(
                    pg_data_row([str(w["committed"]), str(w["reserved"])]),
                    pg_command_complete("SELECT 1"),
                )
            return reply(pg_command_complete("SELECT 0"))
        if upper.startswith("DELETE FROM") and "CXP_TG_RESERVATION_LIMITS" in upper:
            return reply(pg_command_complete("DELETE 0"))
        if upper.startswith("DELETE FROM") and "CXP_TG_RESERVATIONS" in upper:
            self.reservations.pop(p[0], None)
            return reply(pg_command_complete("DELETE 1"))
        if upper.startswith("UPDATE") and "CXP_TG_WINDOWS" in upper:
            lid = p[0]
            amt = float(p[1])
            w = self.windows.get(lid)
            if w is not None:
                w["reserved"] = max(0.0, w["reserved"] - amt)
                if "COMMITTED = COMMITTED" in upper:
                    w["committed"] += amt
            return reply(pg_command_complete("UPDATE 1"))
        if upper.startswith("INSERT INTO") and "CXP_TG_WINDOWS" in upper:
            lid = p[0]
            existing = self.windows.get(lid)
            if existing is not None:
                existing["reserved"] += float(p[3])
            else:
                self.windows[lid] = {"committed": float(p[1]), "reserved": float(p[2])}
            return reply(pg_command_complete("INSERT 0 1"))
        if upper.startswith("INSERT INTO") and "CXP_TG_RESERVATIONS" in upper:
            self.reservations[p[0]] = {"expiresMs": float(p[2]), "limits": {}}
            return reply(pg_command_complete("INSERT 0 1"))
        if upper.startswith("INSERT INTO") and "CXP_TG_RESERVATION_LIMITS" in upper:
            rec = self.reservations.get(p[0])
            if rec is not None:
                rec["limits"][p[1]] = float(p[2])
            return reply(pg_command_complete("INSERT 0 1"))
        if upper.startswith("INSERT INTO") and "CXP_TG_PROOFS" in upper:
            if p[0] in self.proofs:
                return reply(pg_command_complete("INSERT 0 0"))
            self.proofs.add(p[0])
            return reply(
                pg_data_row(["1"]), pg_command_complete("INSERT 0 1")
            )
        if upper.startswith("DELETE FROM") and "CXP_VELOCITY_EVENTS" in upper:
            bucket = p[0]
            cutoff = float(p[1])
            self.velocity[bucket] = [
                e for e in self.velocity.get(bucket, []) if e["ts"] > cutoff
            ]
            return reply(pg_command_complete("DELETE 0"))
        if upper.startswith("INSERT INTO") and "CXP_VELOCITY_EVENTS" in upper:
            self.velocity.setdefault(p[0], []).append(
                {"ts": float(p[1]), "amount": float(p[2])}
            )
            return reply(pg_command_complete("INSERT 0 1"))
        if upper.startswith("SELECT") and "SPEND" in upper and "CALLS" in upper:
            bucket = p[0]
            cutoff = float(p[1])
            events = [e for e in self.velocity.get(bucket, []) if e["ts"] > cutoff]
            spend = sum(e["amount"] for e in events)
            return reply(
                pg_data_row([str(spend), str(len(events))]),
                pg_command_complete("SELECT 1"),
            )
        if upper.startswith("INSERT INTO") and "CXP_NONCES" in upper:
            key, expires_at, now = p[0], float(p[1]), float(p[2])
            existing = self.nonces.get(key)
            if existing is None or existing <= now:
                self.nonces[key] = expires_at
                return reply(
                    pg_data_row(["1"]), pg_command_complete("INSERT 0 1")
                )
            return reply(pg_command_complete("INSERT 0 0"))
        return reply(pg_error(f"fake unsupported query: {sql}"))


def parse_bind_params(payload: bytes) -> list[str]:
    offset = 0
    _, offset = pg_read_cstring(payload, offset)  # portal
    _, offset = pg_read_cstring(payload, offset)  # statement
    fmt_count = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2 + fmt_count * 2
    param_count = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    params: list[str] = []
    for _ in range(param_count):
        length = int.from_bytes(payload[offset : offset + 4], "big", signed=True)
        offset += 4
        if length == -1:
            params.append("")
        else:
            params.append(payload[offset : offset + length].decode("utf-8"))
            offset += length
    return params


async def start_fake_postgres(password: str = "pgpass") -> tuple[asyncio.Server, int, FakePostgres]:
    state = FakePostgres(password)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            startup = await state.read_startup(reader)
            state.users.append(startup.get("user", ""))
            state.databases.append(startup.get("database", ""))
            await state.scram_auth(reader, writer, startup.get("user", ""))
            sql = ""
            params: list[str] = []
            while True:
                type_ch, payload = await pg_read_message(reader)
                if type_ch == "P":
                    _, offset = pg_read_cstring(payload, 0)
                    sql, _ = pg_read_cstring(payload, offset)
                    params = []
                elif type_ch == "B":
                    params = parse_bind_params(payload)
                elif type_ch == "S":
                    writer.write(state.handle_query(sql, params))
                    await writer.drain()
                elif type_ch == "X":
                    break
        except (EOFError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, state


class PostgresStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_scram_nonce_and_velocity(self) -> None:
        server, port, state = await start_fake_postgres()
        connection_string = f"postgres://cxpuser:pgpass@127.0.0.1:{port}/cxpdb"
        stores = create_postgres_stores(
            {"connectionString": connection_string, "queryTimeoutMs": 2000}
        )
        second = create_postgres_stores(
            {"connectionString": connection_string, "queryTimeoutMs": 2000}
        )
        try:
            now = int(time.time() * 1000)
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertTrue(await stores["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertTrue(await second["nonceStore"].has_and_mark("kid:nonce1", now + 10_000, now))
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:nonce2", now + 10_000, now))
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:old", now + 1000, now))
            self.assertFalse(await stores["nonceStore"].has_and_mark("kid:old", now + 5000, now + 2000))
            self.assertTrue(await stores["nonceStore"].has_and_mark("kid:old", now + 5000, now + 2500))

            bucket = "grant:pg"
            t0 = 1_700_000_000_000
            v1 = await stores["velocityTracker"].check_and_reserve(bucket, 60, 60, 100, 2, t0)
            self.assertEqual(v1, {"allowed": True, "currentSpendUsd": 60.0, "currentCalls": 1})
            v2 = await second["velocityTracker"].check_and_reserve(bucket, 50, 60, 100, 2, t0 + 1)
            self.assertFalse(v2["allowed"])
            self.assertEqual(v2["reason"], "velocity_spend_cap_exceeded")
            self.assertEqual(v2["currentSpendUsd"], 60.0)
            self.assertEqual(v2["currentCalls"], 1)
            v3 = await stores["velocityTracker"].check_and_reserve(bucket, 30, 60, 100, 2, t0 + 2)
            self.assertEqual(v3, {"allowed": True, "currentSpendUsd": 90.0, "currentCalls": 2})
            v4 = await second["velocityTracker"].check_and_reserve(bucket, 0, 60, 100, 2, t0 + 3)
            self.assertFalse(v4["allowed"])
            self.assertEqual(v4["reason"], "velocity_call_cap_exceeded")
            self.assertEqual(v4["currentCalls"], 2)
            v5 = await stores["velocityTracker"].check_and_reserve(bucket, 100, 60, 100, 2, t0 + 61_000)
            self.assertEqual(v5, {"allowed": True, "currentSpendUsd": 100.0, "currentCalls": 1})
            self.assertIn("cxpuser", state.users)
            self.assertIn("cxpdb", state.databases)
        finally:
            await stores["close"]()
            await second["close"]()
            server.close()
            await server.wait_closed()

    async def test_tool_gate_store(self) -> None:
        server, port, _ = await start_fake_postgres()
        connection_string = f"postgres://cxpuser:pgpass@127.0.0.1:{port}/cxpdb"
        stores = create_postgres_stores({"connectionString": connection_string, "queryTimeoutMs": 2000})
        second = create_postgres_stores({"connectionString": connection_string, "queryTimeoutMs": 2000})

        def req(at: str, requested: float, create: bool, committed: float = 0, reserved: float = 0, ttl: float = 30, lid: str = "call-60") -> dict:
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

        try:
            t0 = "2026-12-17T00:00:00Z"
            r1 = await stores["toolGateStore"].check_and_reserve(req(t0, 1, True))
            self.assertEqual(r1["outcome"], "available")
            rid1 = r1["reservation_id"]
            over = await second["toolGateStore"].check_and_reserve(req(t0, 2, False))
            self.assertEqual(over, {"outcome": "exhausted", "limit_ids": ["call-60"]})
            self.assertEqual(
                await stores["toolGateStore"].release_reservation(rid1, t0), {"confirmed": True}
            )
            self.assertEqual(
                await stores["toolGateStore"].release_reservation(rid1, t0), {"confirmed": False}
            )
            r2 = await second["toolGateStore"].check_and_reserve(req(t0, 2, True))
            self.assertEqual(r2["outcome"], "available")
            rid2 = r2["reservation_id"]
            await second["toolGateStore"].commit_reservation(rid2, t0)
            self.assertEqual(
                await stores["toolGateStore"].check_and_reserve(req(t0, 1, False)),
                {"outcome": "exhausted", "limit_ids": ["call-60"]},
            )
            t1 = "2026-12-17T00:01:00Z"
            r3 = await stores["toolGateStore"].check_and_reserve(req(t1, 2, True, 0, 0, 1, "call-exp"))
            self.assertEqual(r3["outcome"], "available")
            t2 = "2026-12-17T00:01:02Z"
            self.assertEqual(
                await stores["toolGateStore"].check_and_reserve(req(t2, 1, False, 0, 0, 30, "call-exp")),
                {"outcome": "exhausted", "limit_ids": ["call-exp"]},
            )
            self.assertEqual(await stores["toolGateStore"].mark_proof("proof-1", t0), {"outcome": "marked"})
            self.assertEqual(await second["toolGateStore"].mark_proof("proof-1", t0), {"outcome": "already_consumed"})
        finally:
            await stores["close"]()
            await second["close"]()
            server.close()
            await server.wait_closed()

    async def test_invalid_frame_and_startup_timeout_fail_closed(self) -> None:
        async def frame_handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await FakePostgres().read_startup(reader)
                writer.write(pg_message(b"R", (0).to_bytes(4, "big")) + pg_ready())
                await writer.drain()
                await reader.read(1024)
                bad = b"D" + (2).to_bytes(4, "big")
                writer.write(bad)
                await writer.drain()
                await reader.read(1024)
            except (EOFError, ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        frame_server = await asyncio.start_server(frame_handle, "127.0.0.1", 0)
        frame_port = frame_server.sockets[0].getsockname()[1]
        frame_stores = create_postgres_stores(
            {
                "host": "127.0.0.1",
                "port": frame_port,
                "user": "u",
                "database": "d",
                "password": "p",
                "initSchema": False,
                "connectTimeoutMs": 1000,
                "queryTimeoutMs": 1000,
            }
        )
        try:
            with self.assertRaisesRegex(Exception, "Invalid PostgreSQL frame length"):
                now = int(time.time() * 1000)
                await frame_stores["nonceStore"].has_and_mark("k", now + 10_000, now)
        finally:
            await frame_stores["close"]()
            frame_server.close()
            await frame_server.wait_closed()

        async def silent_handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.read()
            finally:
                writer.close()

        silent_server = await asyncio.start_server(silent_handle, "127.0.0.1", 0)
        silent_port = silent_server.sockets[0].getsockname()[1]
        silent_stores = create_postgres_stores(
            {
                "host": "127.0.0.1",
                "port": silent_port,
                "user": "u",
                "database": "d",
                "password": "p",
                "initSchema": False,
                "connectTimeoutMs": 100,
                "queryTimeoutMs": 100,
            }
        )
        try:
            with self.assertRaisesRegex(Exception, "startup timed out"):
                now = int(time.time() * 1000)
                await silent_stores["nonceStore"].has_and_mark("k", now + 10_000, now)
        finally:
            await silent_stores["close"]()
            silent_server.close()
            await silent_server.wait_closed()

    async def test_truncated_auth_scram_caps_and_schema_validation(self) -> None:
        from cxp_gate.gate_store import _schema_prefix

        for bad_schema in ("bad\nname", "x;DROP", "1abc", "", "a b"):
            if bad_schema == "":
                continue
            with self.assertRaisesRegex(ValueError, "Invalid PostgreSQL schema identifier"):
                _schema_prefix(bad_schema)
        self.assertEqual(_schema_prefix("public"), '"public".')

        async def run_startup(handle) -> Exception:
            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            stores = create_postgres_stores(
                {
                    "host": "127.0.0.1",
                    "port": port,
                    "user": "u",
                    "database": "d",
                    "password": "p",
                    "initSchema": False,
                    "connectTimeoutMs": 1000,
                    "queryTimeoutMs": 1000,
                }
            )
            try:
                now = int(time.time() * 1000)
                await stores["nonceStore"].has_and_mark("k", now + 10_000, now)
                raise AssertionError("expected startup failure")
            except Exception as exc:
                return exc
            finally:
                await stores["close"]()
                server.close()
                await server.wait_closed()

        async def truncated_auth(reader, writer) -> None:
            try:
                await FakePostgres().read_startup(reader)
                writer.write(pg_message(b"R", b"\x00\x00"))
                await writer.drain()
                await reader.read(64)
            except Exception:
                pass
            finally:
                writer.close()

        exc = await run_startup(truncated_auth)
        self.assertRegex(str(exc), "Truncated PostgreSQL authentication frame")

        async def make_scram(iterations: int, send_final: bool):
            async def handle(reader, writer) -> None:
                try:
                    await FakePostgres().read_startup(reader)
                    writer.write(
                        pg_message(b"R", (10).to_bytes(4, "big") + b"SCRAM-SHA-256\x00\x00")
                    )
                    await writer.drain()
                    type_ch, payload = await pg_read_message(reader)
                    assert type_ch == "p"
                    _, offset = pg_read_cstring(payload, 0)
                    cf_len = int.from_bytes(payload[offset : offset + 4], "big")
                    client_first = payload[offset + 4 : offset + 4 + cf_len].decode()
                    bare = client_first[3:]
                    client_nonce = dict(part.split("=", 1) for part in bare.split(","))["r"]
                    salt = b"cxp-salt-16byte!"
                    server_first = (
                        f"r={client_nonce}srv,s={base64.b64encode(salt).decode('ascii')},i={iterations}"
                    )
                    writer.write(
                        pg_message(b"R", (11).to_bytes(4, "big") + server_first.encode())
                    )
                    await writer.drain()
                    if iterations > 1_000_000:
                        await reader.read(64)
                        return
                    await pg_read_message(reader)
                    if send_final:
                        raise AssertionError("not used")
                    writer.write(pg_message(b"R", (0).to_bytes(4, "big")) + pg_ready())
                    await writer.drain()
                    await reader.read(64)
                except Exception:
                    pass
                finally:
                    writer.close()

            return await run_startup(handle)

        exc = await make_scram(1_000_001, False)
        self.assertRegex(str(exc), "SCRAM iteration count is invalid")
        exc = await make_scram(4096, False)
        self.assertRegex(str(exc), "did not complete mutual verification")


if __name__ == "__main__":
    unittest.main()
