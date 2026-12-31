import assert from "node:assert/strict";
import { createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import test from "node:test";
import { createPostgresStores, createRedisStores } from "../src/index.ts";

function listen(server: Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve((server.address() as { port: number }).port));
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

// ---------------------------------------------------------------------------
// Minimal fake Redis server (RESP2) implementing the exact commands used by
// @cxp-js/gate-store, including the sliding-window velocity EVAL semantics.
// ---------------------------------------------------------------------------
interface FakeRedisState {
  readonly strings: Map<string, { expiresAt: number }>;
  readonly velocity: Map<string, { ts: number; amount: number; member: string }[]>;
  readonly toolWindows: Map<string, { committed: number; reserved: number }>;
  readonly toolReservations: Map<string, { expiresMs: number; limits: Map<string, number> }>;
  readonly seenCommands: string[][];
}

function respInt(value: number): string {
  return `:${value}\r\n`;
}

function respArray(items: readonly string[]): string {
  return `*${items.length}\r\n${items.join("")}`;
}

function parseRespCommand(buf: Buffer): { args: string[]; rest: Buffer } | null {
  if (buf.length < 4 || buf[0] !== 42) return null;
  let lineEnd = buf.indexOf("\r\n", 1);
  if (lineEnd === -1) return null;
  const argc = Number.parseInt(buf.toString("utf8", 1, lineEnd), 10);
  let offset = lineEnd + 2;
  const args: string[] = [];
  for (let i = 0; i < argc; i++) {
    if (offset >= buf.length || buf[offset] !== 36) return null;
    lineEnd = buf.indexOf("\r\n", offset + 1);
    if (lineEnd === -1) return null;
    const len = Number.parseInt(buf.toString("utf8", offset + 1, lineEnd), 10);
    const start = lineEnd + 2;
    if (buf.length < start + len + 2) return null;
    args.push(buf.toString("utf8", start, start + len));
    offset = start + len + 2;
  }
  return { args, rest: buf.subarray(offset) };
}

function respBulk(value: string): string {
  return `$${Buffer.byteLength(value, "utf8")}\r\n${value}\r\n`;
}

function fakeRedisReply(state: FakeRedisState, args: string[]): string {
  const cmd = (args[0] ?? "").toUpperCase();
  if (cmd === "AUTH" || cmd === "SELECT") return "+OK\r\n";
  if (cmd === "SET") {
    const key = args[1]!;
    const hasPx = args.includes("PX");
    const ttl = hasPx ? Number(args[4]) : Infinity;
    const now = Date.now();
    const existing = state.strings.get(key);
    if (existing && existing.expiresAt > now && args.includes("NX")) return "$-1\r\n";
    state.strings.set(key, { expiresAt: now + ttl });
    return "+OK\r\n";
  }
  if (cmd === "EVAL") {
    const script = args[1] ?? "";
    if (script.includes("local limitCount")) {
      // gate-00 RESERVE script
      const prefix = args[3]!;
      const nowMs = Number(args[4]);
      const create = args[5] === "1";
      const rid = args[6]!;
      const expiresMs = Number(args[7]);
      const limitCount = Number(args[8]);
      for (const [erid, r] of [...state.toolReservations.entries()]) {
        if (r.expiresMs <= nowMs) {
          for (const [lid, amt] of r.limits) {
            const w = state.toolWindows.get(lid);
            if (w) {
              w.reserved = Math.max(0, w.reserved - amt);
              w.committed += amt;
            }
          }
          state.toolReservations.delete(erid);
        }
      }
      const parsed: { lid: string; limit: number; requested: number; committed: number; reserved: number }[] = [];
      let idx = 9;
      for (let i = 0; i < limitCount; i++) {
        parsed.push({
          lid: args[idx]!,
          limit: Number(args[idx + 1]),
          requested: Number(args[idx + 2]),
          committed: Number(args[idx + 3]),
          reserved: Number(args[idx + 4]),
        });
        idx += 5;
      }
      const exhausted: string[] = [];
      for (const l of parsed) {
        const w = state.toolWindows.get(l.lid) ?? { committed: l.committed, reserved: l.reserved };
        if (w.committed + w.reserved + l.requested > l.limit) exhausted.push(l.lid);
      }
      if (exhausted.length > 0) {
        return respArray([respInt(0), ...exhausted.map((x) => respBulk(x))]);
      }
      if (!create) return respArray([respInt(1)]);
      const limits = new Map<string, number>();
      for (const l of parsed) {
        const w = state.toolWindows.get(l.lid) ?? { committed: l.committed, reserved: l.reserved };
        w.reserved += l.requested;
        state.toolWindows.set(l.lid, w);
        limits.set(l.lid, l.requested);
      }
      state.toolReservations.set(rid, { expiresMs, limits });
      return respArray([respInt(2), respBulk(rid)]);
    }
    if (script.includes("asCommit") || script.includes("rkey")) {
      // gate-00 RELEASE or COMMIT script
      const rid = args[4]!;
      const rec = state.toolReservations.get(rid);
      if (!rec) return respInt(0);
      const isRelease = script.includes("asCommit");
      const asCommit = isRelease ? rec.expiresMs <= Number(args[5]) : true;
      for (const [lid, amt] of rec.limits) {
        const w = state.toolWindows.get(lid);
        if (w) {
          w.reserved = Math.max(0, w.reserved - amt);
          if (asCommit) w.committed += amt;
        }
      }
      state.toolReservations.delete(rid);
      return respInt(isRelease && !asCommit ? 1 : 0);
    }
    const key = args[3]!;
    const now = Number(args[4]);
    const windowMs = Number(args[5]);
    const amount = Number(args[6]);
    const maxSpend = Number(args[7]);
    const maxCalls = Number(args[8]);
    const member = args[9]!;
    const cutoff = now - windowMs;
    const events = (state.velocity.get(key) ?? []).filter((e) => e.ts > cutoff);
    state.velocity.set(key, events);
    const spend = events.reduce((sum, e) => sum + e.amount, 0);
    const calls = events.length;
    if (calls + 1 > maxCalls) {
      return `*4\r\n:0\r\n${respBulk("velocity_call_cap_exceeded")}${respBulk(String(spend))}${respBulk(String(calls))}`;
    }
    if (spend + amount > maxSpend + 1e-9) {
      return `*4\r\n:0\r\n${respBulk("velocity_spend_cap_exceeded")}${respBulk(String(spend))}${respBulk(String(calls))}`;
    }
    events.push({ ts: now, amount, member });
    return `*4\r\n:1\r\n${respBulk("")}${respBulk(String(spend + amount))}${respBulk(String(calls + 1))}`;
  }
  return "-ERR unknown command\r\n";
}

function startFakeRedis(): Promise<{ server: Server; port: number; state: FakeRedisState }> {
  const state: FakeRedisState = {
    strings: new Map(),
    velocity: new Map(),
    toolWindows: new Map(),
    toolReservations: new Map(),
    seenCommands: [],
  };
  const server = createServer((socket: Socket) => {
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        const parsed = parseRespCommand(buf);
        if (parsed === null) return;
        buf = parsed.rest;
        state.seenCommands.push(parsed.args);
        socket.write(fakeRedisReply(state, parsed.args));
      }
    });
  });
  return listen(server).then((port) => ({ server, port, state }));
}

test("Redis stores: AUTH/SELECT, atomic nonce replay/expiry, and sliding-window velocity caps", async () => {
  const { server, port, state } = await startFakeRedis();
  const url = `redis://:s3cret@127.0.0.1:${port}/2`;
  const stores = createRedisStores({ url, commandTimeoutMs: 1000 });
  const second = createRedisStores({ host: "127.0.0.1", port, password: "s3cret", db: 2, commandTimeoutMs: 1000 });
  try {
    const now = Date.now();
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), false);
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), true);
    // A second process/client sharing Redis sees the same replay state.
    assert.equal(await second.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), true);
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce2", now + 10_000, now), false);

    // Expired nonce can be marked again (Redis PX expiry uses real time).
    const shortNow = Date.now();
    assert.equal(await stores.nonceStore.hasAndMark("kid:short", shortNow + 25, shortNow), false);
    await new Promise((resolve) => setTimeout(resolve, 40));
    assert.equal(await stores.nonceStore.hasAndMark("kid:short", Date.now() + 10_000, Date.now()), false);

    // Velocity: max spend 100, max 2 calls in a 60s window.
    const bucket = "grant:test";
    const t0 = 1_700_000_000_000;
    const v1 = await stores.velocityTracker.checkAndReserve(bucket, 60, 60, 100, 2, t0);
    assert.deepEqual(v1, { allowed: true, currentSpendUsd: 60, currentCalls: 1 });
    const v2 = await stores.velocityTracker.checkAndReserve(bucket, 50, 60, 100, 2, t0 + 1);
    assert.equal(v2.allowed, false);
    assert.equal(v2.reason, "velocity_spend_cap_exceeded");
    assert.equal(v2.currentSpendUsd, 60);
    assert.equal(v2.currentCalls, 1);
    // Second client observes the same reserved spend.
    const v3 = await second.velocityTracker.checkAndReserve(bucket, 30, 60, 100, 2, t0 + 2);
    assert.deepEqual(v3, { allowed: true, currentSpendUsd: 90, currentCalls: 2 });
    const v4 = await stores.velocityTracker.checkAndReserve(bucket, 0, 60, 100, 2, t0 + 3);
    assert.equal(v4.allowed, false);
    assert.equal(v4.reason, "velocity_call_cap_exceeded");
    assert.equal(v4.currentCalls, 2);
    // After the window advances, old events are pruned.
    const v5 = await stores.velocityTracker.checkAndReserve(bucket, 100, 60, 100, 2, t0 + 61_000);
    assert.deepEqual(v5, { allowed: true, currentSpendUsd: 100, currentCalls: 1 });

    assert.ok(state.seenCommands.some((c) => c[0] === "AUTH" && c[1] === "s3cret"));
    assert.ok(state.seenCommands.some((c) => c[0] === "SELECT" && c[1] === "2"));
    assert.ok(state.seenCommands.some((c) => c[0] === "SET" && c.includes("NX")));
    assert.ok(state.seenCommands.some((c) => c[0] === "EVAL"));
  } finally {
    await stores.close();
    await second.close();
    await closeServer(server);
  }
});

// ---------------------------------------------------------------------------
// Minimal fake PostgreSQL v3 server: SCRAM-SHA-256 auth + extended query
// protocol emulation of the cxp_nonces and cxp_velocity_events queries.
// ---------------------------------------------------------------------------
function pgCString(value: string): Buffer {
  return Buffer.concat([Buffer.from(value, "utf8"), Buffer.from([0])]);
}

function pgMessage(type: string, payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header.write(type, 0, "ascii");
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

function pgRowDescription(fields: readonly string[]): Buffer {
  const count = Buffer.alloc(2);
  count.writeInt16BE(fields.length, 0);
  const parts: Buffer[] = [count];
  for (const name of fields) {
    const meta = Buffer.alloc(18);
    meta.writeInt32BE(0, 0);
    meta.writeInt16BE(0, 4);
    meta.writeInt32BE(25, 6);
    meta.writeInt16BE(-1, 10);
    meta.writeInt32BE(-1, 12);
    meta.writeInt16BE(0, 16);
    parts.push(pgCString(name), meta);
  }
  return pgMessage("T", Buffer.concat(parts));
}

function pgDataRow(values: readonly string[]): Buffer {
  const parts: Buffer[] = [];
  for (const value of values) {
    const bytes = Buffer.from(value, "utf8");
    const len = Buffer.alloc(4);
    len.writeInt32BE(bytes.length, 0);
    parts.push(len, bytes);
  }
  const count = Buffer.alloc(2);
  count.writeInt16BE(values.length, 0);
  return pgMessage("D", Buffer.concat([count, ...parts]));
}

function pgReady(): Buffer {
  return pgMessage("Z", Buffer.from("I", "ascii"));
}

function pgCommandComplete(tag: string): Buffer {
  return pgMessage("C", pgCString(tag));
}

function pgError(message: string): Buffer {
  return pgMessage(
    "E",
    Buffer.concat([
      Buffer.from("S", "ascii"),
      pgCString("ERROR"),
      Buffer.from("V", "ascii"),
      pgCString("ERROR"),
      Buffer.from("C", "ascii"),
      pgCString("XX000"),
      Buffer.from("M", "ascii"),
      pgCString(message),
      Buffer.from([0]),
    ])
  );
}

interface FakePgState {
  readonly nonces: Map<string, number>;
  readonly velocity: Map<string, { ts: number; amount: number }[]>;
  readonly toolWindows: Map<string, { committed: number; reserved: number }>;
  readonly toolReservations: Map<string, { expiresMs: number; limits: Map<string, number> }>;
  readonly toolProofs: Set<string>;
  readonly users: string[];
  readonly databases: string[];
}

interface PgSession {
  phase: "startup" | "auth" | "ready";
  buf: Buffer;
  query: string;
  params: string[];
  clientFirstBare: string;
  serverFirst: string;
}

function pgReadCString(buf: Buffer, offset: number): { value: string; next: number } {
  const end = buf.indexOf(0, offset);
  return { value: buf.toString("utf8", offset, end), next: end + 1 };
}

function pgSendQueryResult(socket: Socket, state: FakePgState, session: PgSession): void {
  const sql = session.query.trim();
  const upper = sql.toUpperCase();
  const p = session.params;
  const reply = (chunks: Buffer[]): void => {
    socket.write(Buffer.concat([...chunks, pgReady()]));
  };
  if (upper.startsWith("CREATE ")) {
    reply([pgCommandComplete("CREATE TABLE")]);
    return;
  }
  if (upper === "BEGIN" || upper === "COMMIT" || upper === "ROLLBACK") {
    reply([pgCommandComplete(upper)]);
    return;
  }
  if (upper.startsWith("SELECT PG_ADVISORY_XACT_LOCK")) {
    reply([pgCommandComplete("SELECT 1")]);
    return;
  }
  if (upper.startsWith("SELECT") && upper.includes("CXP_TG_RESERVATIONS")) {
    if (upper.includes("EXPIRES_MS <=")) {
      const cutoff = Number(p[0]);
      const rows: (readonly string[])[] = [];
      for (const [rid, r] of state.toolReservations) {
        if (r.expiresMs <= cutoff) rows.push([rid]);
      }
      reply([
        pgRowDescription(["reservation_id"]),
        ...rows.map((r) => pgDataRow(r)),
        pgCommandComplete(`SELECT ${rows.length}`),
      ]);
    } else {
      const rec = state.toolReservations.get(p[0]!);
      if (rec) {
        reply([
          pgRowDescription(["expires_ms"]),
          pgDataRow([String(rec.expiresMs)]),
          pgCommandComplete("SELECT 1"),
        ]);
      } else {
        reply([pgRowDescription(["expires_ms"]), pgCommandComplete("SELECT 0")]);
      }
    }
    return;
  }
  if (upper.startsWith("SELECT") && upper.includes("CXP_TG_RESERVATION_LIMITS")) {
    const rid = p[0]!;
    const rec = state.toolReservations.get(rid);
    const rows = rec ? [...rec.limits.entries()] : [];
    reply([
      pgRowDescription(["limit_id", "requested_amount"]),
      ...rows.map(([lid, amt]) => pgDataRow([lid, String(amt)])),
      pgCommandComplete(`SELECT ${rows.length}`),
    ]);
    return;
  }
  if (upper.startsWith("SELECT") && upper.includes("CXP_TG_WINDOWS")) {
    const lid = p[0]!;
    const w = state.toolWindows.get(lid);
    if (w) {
      reply([
        pgRowDescription(["committed", "reserved"]),
        pgDataRow([String(w.committed), String(w.reserved)]),
        pgCommandComplete("SELECT 1"),
      ]);
    } else {
      reply([pgRowDescription(["committed", "reserved"]), pgCommandComplete("SELECT 0")]);
    }
    return;
  }
  if (upper.startsWith("DELETE FROM") && upper.includes("CXP_TG_RESERVATION_LIMITS")) {
    reply([pgCommandComplete("DELETE 0")]);
    return;
  }
  if (upper.startsWith("DELETE FROM") && upper.includes("CXP_TG_RESERVATIONS")) {
    state.toolReservations.delete(p[0]!);
    reply([pgCommandComplete("DELETE 1")]);
    return;
  }
  if (upper.startsWith("UPDATE") && upper.includes("CXP_TG_WINDOWS")) {
    const lid = p[0]!;
    const amt = Number(p[1]);
    const w = state.toolWindows.get(lid);
    if (w) {
      w.reserved = Math.max(0, w.reserved - amt);
      if (upper.includes("COMMITTED = COMMITTED")) w.committed += amt;
    }
    reply([pgCommandComplete("UPDATE 1")]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_TG_WINDOWS")) {
    const lid = p[0]!;
    const existing = state.toolWindows.get(lid);
    if (existing) {
      existing.reserved += Number(p[3]);
    } else {
      state.toolWindows.set(lid, { committed: Number(p[1]), reserved: Number(p[2]) });
    }
    reply([pgCommandComplete("INSERT 0 1")]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_TG_RESERVATIONS")) {
    state.toolReservations.set(p[0]!, { expiresMs: Number(p[2]), limits: new Map() });
    reply([pgCommandComplete("INSERT 0 1")]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_TG_RESERVATION_LIMITS")) {
    state.toolReservations.get(p[0]!)?.limits.set(p[1]!, Number(p[2]));
    reply([pgCommandComplete("INSERT 0 1")]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_TG_PROOFS")) {
    const proofId = p[0]!;
    if (state.toolProofs.has(proofId)) {
      reply([pgCommandComplete("INSERT 0 0")]);
    } else {
      state.toolProofs.add(proofId);
      reply([pgRowDescription(["exists"]), pgDataRow(["1"]), pgCommandComplete("INSERT 0 1")]);
    }
    return;
  }
  if (upper.startsWith("DELETE FROM") && upper.includes("CXP_VELOCITY_EVENTS")) {
    const bucket = p[0]!;
    const cutoff = Number(p[1]);
    state.velocity.set(bucket, (state.velocity.get(bucket) ?? []).filter((e) => e.ts > cutoff));
    reply([pgCommandComplete("DELETE 0")]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_VELOCITY_EVENTS")) {
    const bucket = p[0]!;
    const events = state.velocity.get(bucket) ?? [];
    events.push({ ts: Number(p[1]), amount: Number(p[2]) });
    state.velocity.set(bucket, events);
    reply([pgCommandComplete("INSERT 0 1")]);
    return;
  }
  if (upper.startsWith("SELECT") && upper.includes("CXP_VELOCITY_EVENTS")) {
    const bucket = p[0]!;
    const cutoff = Number(p[1]);
    const events = (state.velocity.get(bucket) ?? []).filter((e) => e.ts > cutoff);
    const spend = events.reduce((sum, e) => sum + e.amount, 0);
    reply([
      pgRowDescription(["spend", "calls"]),
      pgDataRow([String(spend), String(events.length)]),
      pgCommandComplete("SELECT 1"),
    ]);
    return;
  }
  if (upper.startsWith("INSERT INTO") && upper.includes("CXP_NONCES")) {
    const key = p[0]!;
    const expiresAt = Number(p[1]);
    const now = Number(p[2]);
    const existing = state.nonces.get(key);
    if (existing === undefined || existing <= now) {
      state.nonces.set(key, expiresAt);
      reply([pgRowDescription(["exists"]), pgDataRow(["1"]), pgCommandComplete("INSERT 0 1")]);
    } else {
      reply([pgCommandComplete("INSERT 0 0")]);
    }
    return;
  }
  reply([pgError(`fake unsupported query: ${sql}`)]);
}

function pgInt32(value: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeInt32BE(value, 0);
  return b;
}

function pgAttrs(message: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of message.split(",")) {
    const eq = part.indexOf("=");
    if (eq > 0) out[part.slice(0, eq)] = part.slice(eq + 1);
  }
  return out;
}

function startFakePostgres(): Promise<{ server: Server; port: number; state: FakePgState }> {
  const state: FakePgState = {
    nonces: new Map(),
    velocity: new Map(),
    toolWindows: new Map(),
    toolReservations: new Map(),
    toolProofs: new Set(),
    users: [],
    databases: [],
  };
  const password = "pgpass";
  const salt = Buffer.from("0123456789abcdef");
  const serverNonce = "srvnonce";

  const handleAuth = (socket: Socket, session: PgSession, payload: Buffer): void => {
    if (session.clientFirstBare === "") {
      const mech = pgReadCString(payload, 0);
      const len = payload.readInt32BE(mech.next);
      const clientFirst = payload.toString("utf8", mech.next + 4, mech.next + 4 + len);
      assert.equal(mech.value, "SCRAM-SHA-256");
      session.clientFirstBare = clientFirst.startsWith("n,,") ? clientFirst.slice(3) : clientFirst;
      const attrs = pgAttrs(session.clientFirstBare);
      session.serverFirst = `r=${attrs.r ?? ""}${serverNonce},s=${salt.toString("base64")},i=4096`;
      socket.write(
        pgMessage("R", Buffer.concat([pgInt32(11), Buffer.from(session.serverFirst, "utf8")]))
      );
      return;
    }
    const finalMsg = payload.toString("utf8");
    const proofIdx = finalMsg.lastIndexOf(",p=");
    const withoutProof = finalMsg.slice(0, proofIdx);
    const proof = Buffer.from(finalMsg.slice(proofIdx + 3), "base64");
    const salted = pbkdf2Sync(password, salt, 4096, 32, "sha256");
    const clientKey = createHmac("sha256", salted).update("Client Key").digest();
    const storedKey = createHash("sha256").update(clientKey).digest();
    const authMessage = `${session.clientFirstBare},${session.serverFirst},${withoutProof}`;
    const clientSig = createHmac("sha256", storedKey).update(authMessage).digest();
    const recovered = Buffer.alloc(clientKey.length);
    for (let i = 0; i < clientKey.length; i++) recovered[i] = clientSig[i]! ^ proof[i]!;
    const recoveredHash = createHash("sha256").update(recovered).digest();
    if (!recoveredHash.equals(storedKey)) {
      socket.end(pgError("SCRAM proof mismatch"));
      return;
    }
    const serverKey = createHmac("sha256", salted).update("Server Key").digest();
    const serverSig = createHmac("sha256", serverKey).update(authMessage).digest("base64");
    socket.write(
      Buffer.concat([
        pgMessage("R", Buffer.concat([pgInt32(12), Buffer.from(`v=${serverSig}`, "utf8")])),
        pgMessage("R", pgInt32(0)),
        pgMessage(
          "S",
          Buffer.concat([pgCString("server_version"), pgCString("16.0")])
        ),
        pgReady(),
      ])
    );
    session.phase = "ready";
  };

  const processBuffer = (socket: Socket, session: PgSession): void => {
    for (;;) {
      if (session.phase === "startup") {
        if (session.buf.length < 4) return;
        const totalLen = session.buf.readInt32BE(0);
        if (totalLen === 8 && session.buf.length >= 8 && session.buf.readInt32BE(4) === 80877103) {
          session.buf = session.buf.subarray(8);
          socket.write(Buffer.from("N", "ascii"));
          continue;
        }
        if (session.buf.length < totalLen) return;
        const payload = session.buf.subarray(4, totalLen);
        session.buf = session.buf.subarray(totalLen);
        let off = 4;
        const kv: Record<string, string> = {};
        while (off < payload.length && payload[off] !== 0) {
          const k = pgReadCString(payload, off);
          const v = pgReadCString(payload, k.next);
          kv[k.value] = v.value;
          off = v.next;
        }
        if (kv.user) state.users.push(kv.user);
        if (kv.database) state.databases.push(kv.database);
        session.phase = "auth";
        socket.write(
          pgMessage("R", Buffer.concat([pgInt32(10), Buffer.from("SCRAM-SHA-256\0\0", "utf8")]))
        );
        continue;
      }
      if (session.buf.length < 5) return;
      const type = String.fromCharCode(session.buf[0]!);
      const total = 1 + session.buf.readInt32BE(1);
      if (session.buf.length < total) return;
      const payload = session.buf.subarray(5, total);
      session.buf = session.buf.subarray(total);
      if (session.phase === "auth") {
        if (type === "p") handleAuth(socket, session, payload);
        continue;
      }
      if (type === "P") {
        const stmt = pgReadCString(payload, 0);
        const sql = pgReadCString(payload, stmt.next);
        session.query = sql.value;
      } else if (type === "B") {
        const portal = pgReadCString(payload, 0);
        const stmt = pgReadCString(payload, portal.next);
        let off = stmt.next;
        const fmtCount = payload.readInt16BE(off);
        off += 2 + fmtCount * 2;
        const paramCount = payload.readInt16BE(off);
        off += 2;
        const params: string[] = [];
        for (let i = 0; i < paramCount; i++) {
          const len = payload.readInt32BE(off);
          off += 4;
          if (len === -1) {
            params.push("");
          } else {
            params.push(payload.toString("utf8", off, off + len));
            off += len;
          }
        }
        session.params = params;
      } else if (type === "S") {
        pgSendQueryResult(socket, state, session);
      }
    }
  };

  const server = createServer((socket: Socket) => {
    const session: PgSession = {
      phase: "startup",
      buf: Buffer.alloc(0),
      query: "",
      params: [],
      clientFirstBare: "",
      serverFirst: "",
    };
    socket.on("data", (chunk: Buffer) => {
      session.buf = Buffer.concat([session.buf, chunk]);
      processBuffer(socket, session);
    });
  });
  return listen(server).then((port) => ({ server, port, state }));
}

test("Postgres stores: SCRAM-SHA-256 handshake, atomic nonce replay/expiry, and velocity caps", async () => {
  const { server, port, state } = await startFakePostgres();
  const connectionString = `postgres://cxpuser:pgpass@127.0.0.1:${port}/cxpdb`;
  const stores = createPostgresStores({ connectionString, queryTimeoutMs: 2000 });
  const second = createPostgresStores({ connectionString, queryTimeoutMs: 2000 });
  try {
    const now = Date.now();
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), false);
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), true);
    assert.equal(await second.nonceStore.hasAndMark("kid:nonce1", now + 10_000, now), true);
    assert.equal(await stores.nonceStore.hasAndMark("kid:nonce2", now + 10_000, now), false);
    // Expired nonce is atomically refreshed and treated as newly marked.
    assert.equal(await stores.nonceStore.hasAndMark("kid:old", now + 1000, now), false);
    assert.equal(await stores.nonceStore.hasAndMark("kid:old", now + 5000, now + 2000), false);
    assert.equal(await stores.nonceStore.hasAndMark("kid:old", now + 5000, now + 2500), true);

    const bucket = "grant:pg";
    const t0 = 1_700_000_000_000;
    const v1 = await stores.velocityTracker.checkAndReserve(bucket, 60, 60, 100, 2, t0);
    assert.deepEqual(v1, { allowed: true, currentSpendUsd: 60, currentCalls: 1 });
    const v2 = await second.velocityTracker.checkAndReserve(bucket, 50, 60, 100, 2, t0 + 1);
    assert.equal(v2.allowed, false);
    assert.equal(v2.reason, "velocity_spend_cap_exceeded");
    assert.equal(v2.currentSpendUsd, 60);
    assert.equal(v2.currentCalls, 1);
    const v3 = await stores.velocityTracker.checkAndReserve(bucket, 30, 60, 100, 2, t0 + 2);
    assert.deepEqual(v3, { allowed: true, currentSpendUsd: 90, currentCalls: 2 });
    const v4 = await second.velocityTracker.checkAndReserve(bucket, 0, 60, 100, 2, t0 + 3);
    assert.equal(v4.allowed, false);
    assert.equal(v4.reason, "velocity_call_cap_exceeded");
    assert.equal(v4.currentCalls, 2);
    const v5 = await stores.velocityTracker.checkAndReserve(bucket, 100, 60, 100, 2, t0 + 61_000);
    assert.deepEqual(v5, { allowed: true, currentSpendUsd: 100, currentCalls: 1 });

    assert.ok(state.users.includes("cxpuser"));
    assert.ok(state.databases.includes("cxpdb"));
  } finally {
    await stores.close();
    await second.close();
    await closeServer(server);
  }
});

function reserveReq(
  at: string,
  requested: number,
  create: boolean,
  committed = 0,
  reserved = 0,
  ttl = 30,
  id = "call-60"
): {
  evaluation_time: string;
  reservation_ttl: number;
  create_reservation: boolean;
  limits: {
    id: string;
    kind: "calls";
    limit: number;
    requested_amount: number;
    window_seconds: number;
    committed: number;
    reserved: number;
  }[];
} {
  return {
    evaluation_time: at,
    reservation_ttl: ttl,
    create_reservation: create,
    limits: [
      {
        id,
        kind: "calls",
        limit: 2,
        requested_amount: requested,
        window_seconds: 60,
        committed,
        reserved,
      },
    ],
  };
}

test("Redis tool-gate store: reserve, release, commit, expiry sweep and proof replay", async () => {
  const { server, port } = await startFakeRedis();
  const url = `redis://127.0.0.1:${port}`;
  const stores = createRedisStores({ url, commandTimeoutMs: 1000 });
  const second = createRedisStores({ url, commandTimeoutMs: 1000 });
  try {
    const t0 = "2026-12-17T00:00:00Z";
    const r1 = await stores.toolGateStore.checkAndReserve(reserveReq(t0, 1, true));
    assert.equal(r1.outcome, "available");
    assert.ok(r1.outcome === "available" && typeof r1.reservation_id === "string");
    const rid1 = (r1 as { reservation_id: string }).reservation_id;

    // Second client sees the reservation and rejects an over-limit request.
    const over = await second.toolGateStore.checkAndReserve(reserveReq(t0, 2, false));
    assert.deepEqual(over, { outcome: "exhausted", limit_ids: ["call-60"] });

    // Releasing restores capacity.
    assert.deepEqual(await stores.toolGateStore.releaseReservation(rid1, t0), { confirmed: true });
    assert.deepEqual(await stores.toolGateStore.releaseReservation(rid1, t0), { confirmed: false });

    const r2 = await second.toolGateStore.checkAndReserve(reserveReq(t0, 2, true));
    assert.equal(r2.outcome, "available");
    const rid2 = (r2 as { reservation_id: string }).reservation_id;
    await second.toolGateStore.commitReservation(rid2, t0);
    assert.deepEqual(
      await stores.toolGateStore.checkAndReserve(reserveReq(t0, 1, false)),
      { outcome: "exhausted", limit_ids: ["call-60"] }
    );

    // Expired reservation resolves to committed and blocks further reservation.
    const t1 = "2026-12-17T00:01:00Z";
    const r3 = await stores.toolGateStore.checkAndReserve(reserveReq(t1, 2, true, 0, 0, 1, "call-exp"));
    assert.equal(r3.outcome, "available");
    const t2 = "2026-12-17T00:01:02Z";
    assert.deepEqual(
      await stores.toolGateStore.checkAndReserve(reserveReq(t2, 1, false, 0, 0, 30, "call-exp")),
      { outcome: "exhausted", limit_ids: ["call-exp"] }
    );

    assert.deepEqual(await stores.toolGateStore.markProof("proof-1", t0), { outcome: "marked" });
    assert.deepEqual(await second.toolGateStore.markProof("proof-1", t0), {
      outcome: "already_consumed",
    });
  } finally {
    await stores.close();
    await second.close();
    await closeServer(server);
  }
});

test("Postgres tool-gate store: reserve, release, commit, expiry sweep and proof replay", async () => {
  const { server, port } = await startFakePostgres();
  const connectionString = `postgres://cxpuser:pgpass@127.0.0.1:${port}/cxpdb`;
  const stores = createPostgresStores({ connectionString, queryTimeoutMs: 2000 });
  const second = createPostgresStores({ connectionString, queryTimeoutMs: 2000 });
  try {
    const t0 = "2026-12-17T00:00:00Z";
    const r1 = await stores.toolGateStore.checkAndReserve(reserveReq(t0, 1, true));
    assert.equal(r1.outcome, "available");
    const rid1 = (r1 as { reservation_id: string }).reservation_id;

    const over = await second.toolGateStore.checkAndReserve(reserveReq(t0, 2, false));
    assert.deepEqual(over, { outcome: "exhausted", limit_ids: ["call-60"] });

    assert.deepEqual(await stores.toolGateStore.releaseReservation(rid1, t0), { confirmed: true });
    assert.deepEqual(await stores.toolGateStore.releaseReservation(rid1, t0), { confirmed: false });

    const r2 = await second.toolGateStore.checkAndReserve(reserveReq(t0, 2, true));
    assert.equal(r2.outcome, "available");
    const rid2 = (r2 as { reservation_id: string }).reservation_id;
    await second.toolGateStore.commitReservation(rid2, t0);
    assert.deepEqual(
      await stores.toolGateStore.checkAndReserve(reserveReq(t0, 1, false)),
      { outcome: "exhausted", limit_ids: ["call-60"] }
    );

    const t1 = "2026-12-17T00:01:00Z";
    const r3 = await stores.toolGateStore.checkAndReserve(reserveReq(t1, 2, true, 0, 0, 1, "call-exp"));
    assert.equal(r3.outcome, "available");
    const t2 = "2026-12-17T00:01:02Z";
    assert.deepEqual(
      await stores.toolGateStore.checkAndReserve(reserveReq(t2, 1, false, 0, 0, 30, "call-exp")),
      { outcome: "exhausted", limit_ids: ["call-exp"] }
    );

    assert.deepEqual(await stores.toolGateStore.markProof("proof-1", t0), { outcome: "marked" });
    assert.deepEqual(await second.toolGateStore.markProof("proof-1", t0), {
      outcome: "already_consumed",
    });
  } finally {
    await stores.close();
    await second.close();
    await closeServer(server);
  }
});

test("Redis wire client rejects malformed RESP length frames fail-closed", async () => {
  for (const [payload, pattern] of [
    ["$abc\r\n", /Invalid RESP bulk length/],
    ["$-2\r\n", /Invalid RESP bulk length/],
    ["*-2\r\n", /Invalid RESP array length/],
    ["$99999999999999999999\r\n", /Invalid RESP bulk length/],
    ["$3\r\nabcXX", /Invalid RESP bulk terminator/],
  ] as const) {
    const server = createServer((socket: Socket) => {
      socket.on("data", () => {
        socket.write(payload);
      });
    });
    const port = await listen(server);
    const stores = createRedisStores({
      host: "127.0.0.1",
      port,
      commandTimeoutMs: 500,
    });
    try {
      await assert.rejects(
        () => stores.nonceStore.hasAndMark("malformed:nonce", Date.now() + 10_000, Date.now()),
        pattern
      );
    } finally {
      await stores.close();
      await closeServer(server);
    }
  }
});

test("Postgres wire client rejects invalid frame lengths and startup timeouts fail-closed", async () => {
  const frameServer = createServer((socket: Socket) => {
    let phase = 0;
    socket.on("data", () => {
      if (phase === 0) {
        phase = 1;
        socket.write(Buffer.concat([pgMessage("R", pgInt32(0)), pgReady()]));
        return;
      }
      if (phase === 1) {
        phase = 2;
        const bad = Buffer.alloc(5);
        bad.write("D", 0, "ascii");
        bad.writeInt32BE(2, 1);
        socket.write(bad);
      }
    });
  });
  const framePort = await listen(frameServer);
  const frameStores = createPostgresStores({
    host: "127.0.0.1",
    port: framePort,
    user: "u",
    database: "d",
    password: "p",
    initSchema: false,
    connectTimeoutMs: 1000,
    queryTimeoutMs: 1000,
  });
  try {
    await assert.rejects(
      () => frameStores.nonceStore.hasAndMark("k", Date.now() + 10_000, Date.now()),
      /Invalid PostgreSQL frame length/
    );
  } finally {
    await frameStores.close();
    await closeServer(frameServer);
  }

  const silentServer = createServer((socket: Socket) => {
    // Accept TCP but never answer startup; drain input so peer FIN closes it.
    socket.resume();
  });
  const silentPort = await listen(silentServer);
  const silentStores = createPostgresStores({
    host: "127.0.0.1",
    port: silentPort,
    user: "u",
    database: "d",
    password: "p",
    initSchema: false,
    connectTimeoutMs: 100,
    queryTimeoutMs: 100,
  });
  try {
    await assert.rejects(
      () => silentStores.nonceStore.hasAndMark("k", Date.now() + 10_000, Date.now()),
      /startup timed out/
    );
  } finally {
    await silentStores.close();
    await closeServer(silentServer);
  }
});


test("Redis nonce store rejects unexpected SET NX replies fail-closed", async () => {
  const server = createServer((socket: Socket) => {
    socket.on("data", () => {
      socket.write("+WEIRD\r\n");
    });
  });
  const port = await listen(server);
  const stores = createRedisStores({ host: "127.0.0.1", port, commandTimeoutMs: 500 });
  try {
    await assert.rejects(
      () => stores.nonceStore.hasAndMark("unexpected:reply", Date.now() + 10_000, Date.now()),
      /Unexpected Redis SET NX reply: WEIRD/
    );
  } finally {
    await stores.close();
    await closeServer(server);
  }
});

test("Postgres wire client rejects truncated authentication frames", async () => {
  const server = createServer((socket: Socket) => {
    socket.on("data", () => {
      socket.write(pgMessage("R", Buffer.from([0, 1])));
    });
  });
  const port = await listen(server);
  const stores = createPostgresStores({
    host: "127.0.0.1",
    port,
    user: "u",
    database: "d",
    password: "p",
    initSchema: false,
    connectTimeoutMs: 1000,
    queryTimeoutMs: 1000,
  });
  try {
    await assert.rejects(
      () => stores.nonceStore.hasAndMark("k", Date.now() + 10_000, Date.now()),
      /Truncated PostgreSQL authentication frame/
    );
  } finally {
    await stores.close();
    await closeServer(server);
  }
});

test("Postgres SCRAM requires a final server verifier signature", async () => {
  const server = createServer((socket: Socket) => {
    let phase = 0;
    let received = "";
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("latin1");
      if (phase === 0) {
        phase = 1;
        socket.write(
          pgMessage(
            "R",
            Buffer.concat([pgInt32(10), Buffer.from("SCRAM-SHA-256\0\0", "utf8")])
          )
        );
        return;
      }
      if (phase === 1) {
        const match = /r=([A-Za-z0-9+/=]+)/.exec(received);
        if (!match) return;
        phase = 2;
        const combinedNonce = `${match[1]}SERVERNONCE`;
        const salt = Buffer.from("salt-salt").toString("base64");
        const serverFirst = `r=${combinedNonce},s=${salt},i=4096`;
        socket.write(
          pgMessage("R", Buffer.concat([pgInt32(11), Buffer.from(serverFirst, "utf8")]))
        );
        return;
      }
      if (phase === 2 && received.includes("p=")) {
        phase = 3;
        // AuthenticationSASLFinal with no verifier attribute must fail closed.
        socket.write(pgMessage("R", pgInt32(12)));
      }
    });
  });
  const port = await listen(server);
  const stores = createPostgresStores({
    host: "127.0.0.1",
    port,
    user: "u",
    database: "d",
    password: "p",
    initSchema: false,
    connectTimeoutMs: 2000,
    queryTimeoutMs: 2000,
  });
  try {
    await assert.rejects(
      () => stores.nonceStore.hasAndMark("k", Date.now() + 10_000, Date.now()),
      /PostgreSQL SCRAM server signature missing/
    );
  } finally {
    await stores.close();
    await closeServer(server);
  }
});
