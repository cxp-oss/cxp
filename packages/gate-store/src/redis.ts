/**
 * Redis distributed nonce and velocity stores over the RESP wire protocol.
 *
 * Zero third-party dependencies: uses only node:net, node:tls, node:events and node:crypto.
 * Both operations are atomic on the Redis server:
 *  - nonce replay marking uses `SET key 1 PX ttl NX`
 *  - spend/call velocity uses a single Lua `EVAL` script that prunes the sliding
 *    window, checks caps and reserves the new event in one atomic step.
 */
import { randomBytes } from "node:crypto";
import type {
  AsyncNonceStore,
  AsyncToolGateStore,
  AsyncVelocityTracker,
  ProofMarkOutcome,
  ReleaseOutcome,
  ReserveOutcome,
  ReserveRequest,
  VelocityCheckResult,
} from "../../gate/src/index.ts";

export interface RedisTlsOptions {
  readonly rejectUnauthorized?: boolean;
  readonly ca?: string | Buffer;
  readonly servername?: string;
}

export interface RedisStoreOptions {
  /** e.g. redis://[:password@]host:port[/db] or rediss://... */
  readonly url?: string;
  readonly host?: string;
  readonly port?: number;
  readonly username?: string;
  readonly password?: string;
  readonly db?: number;
  readonly tls?: boolean | RedisTlsOptions;
  /** Namespace prefix for every key. Default: "cxp:". */
  readonly keyPrefix?: string;
  readonly connectTimeoutMs?: number;
  readonly commandTimeoutMs?: number;
}

class RespError extends Error {
  readonly code: string;
  constructor(message: string) {
    super(message);
    this.name = "RespError";
    const space = message.indexOf(" ");
    this.code = space === -1 ? message : message.slice(0, space);
  }
}

type RespParsed =
  | { readonly complete: true; readonly value: string | number | null | RespParsed[] | RespError; readonly offset: number }
  | { readonly complete: false };

const RESP_MAX_BULK_BYTES = 64 * 1024 * 1024;
const RESP_MAX_ARRAY_ITEMS = 1_000_000;

function parseResp(buf: Buffer, offset: number): RespParsed {
  if (offset >= buf.length) return { complete: false };
  const prefix = buf[offset]!;
  const crlf = buf.indexOf("\r\n", offset + 1);
  if (prefix === 43 || prefix === 45 || prefix === 58) {
    // + simple string, - error, : integer
    if (crlf === -1) return { complete: false };
    const text = buf.toString("utf8", offset + 1, crlf);
    const next = crlf + 2;
    if (prefix === 43) return { complete: true, value: text, offset: next };
    if (prefix === 45) return { complete: true, value: new RespError(text), offset: next };
    if (!/^-?[0-9]+(?![\s\S])/.test(text)) throw new Error(`Invalid RESP integer: ${text}`);
    return { complete: true, value: Number.parseInt(text, 10), offset: next };
  }
  if (prefix === 36) {
    // $ bulk string
    if (crlf === -1) return { complete: false };
    const lenText = buf.toString("utf8", offset + 1, crlf);
    if (!/^-?[0-9]+(?![\s\S])/.test(lenText)) throw new Error(`Invalid RESP bulk length: ${lenText}`);
    const len = Number.parseInt(lenText, 10);
    if (!Number.isSafeInteger(len) || len < -1 || len > RESP_MAX_BULK_BYTES) {
      throw new Error(`Invalid RESP bulk length: ${lenText}`);
    }
    if (len === -1) return { complete: true, value: null, offset: crlf + 2 };
    const start = crlf + 2;
    const end = start + len;
    if (buf.length < end + 2) return { complete: false };
    if (buf[end] !== 13 || buf[end + 1] !== 10) {
      throw new Error("Invalid RESP bulk terminator");
    }
    return { complete: true, value: buf.toString("utf8", start, end), offset: end + 2 };
  }
  if (prefix === 42) {
    // * array
    if (crlf === -1) return { complete: false };
    const countText = buf.toString("utf8", offset + 1, crlf);
    if (!/^-?[0-9]+(?![\s\S])/.test(countText)) throw new Error(`Invalid RESP array length: ${countText}`);
    const count = Number.parseInt(countText, 10);
    if (!Number.isSafeInteger(count) || count < -1 || count > RESP_MAX_ARRAY_ITEMS) {
      throw new Error(`Invalid RESP array length: ${countText}`);
    }
    if (count === -1) return { complete: true, value: null, offset: crlf + 2 };
    const items: RespParsed[] = [];
    let cursor = crlf + 2;
    let value: (string | number | null | RespParsed | RespError)[] = [];
    for (let i = 0; i < count; i++) {
      const parsed = parseResp(buf, cursor);
      if (!parsed.complete) return { complete: false };
      items.push(parsed);
      value.push(parsed.value);
      cursor = parsed.offset;
    }
    return { complete: true, value: value as unknown as RespParsed[], offset: cursor };
  }
  throw new Error(`Unsupported RESP prefix byte: ${prefix}`);
}

function encodeCommand(args: readonly string[]): Buffer {
  const chunks: Buffer[] = [Buffer.from(`*${args.length}\r\n`, "utf8")];
  for (const arg of args) {
    const bytes = Buffer.from(arg, "utf8");
    chunks.push(Buffer.from(`$${bytes.length}\r\n`, "utf8"), bytes, Buffer.from("\r\n", "utf8"));
  }
  return Buffer.concat(chunks);
}

interface PendingReply {
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
}

export class RedisClient {
  private readonly options: RedisStoreOptions;
  private socket: import("node:net").Socket | undefined;
  private connecting: Promise<void> | undefined;
  private buffer: Buffer = Buffer.alloc(0);
  private readonly pending: PendingReply[] = [];
  private closed = false;

  constructor(options: RedisStoreOptions) {
    this.options = options;
  }

  async connect(): Promise<void> {
    if (this.socket !== undefined && !this.socket.destroyed) return;
    if (this.connecting !== undefined) return this.connecting;
    this.connecting = this.establish().finally(() => {
      this.connecting = undefined;
    });
    return this.connecting;
  }

  private resolvedEndpoint(): {
    readonly host: string;
    readonly port: number;
    readonly username?: string;
    readonly password?: string;
    readonly db: number;
    readonly tls: boolean | RedisTlsOptions;
  } {
    const o = this.options;
    let host = o.host ?? "127.0.0.1";
    let port = o.port ?? 6379;
    let username = o.username;
    let password = o.password;
    let db = o.db ?? 0;
    let tls: boolean | RedisTlsOptions = o.tls ?? false;
    if (o.url) {
      const url = new URL(o.url);
      if (url.protocol !== "redis:" && url.protocol !== "rediss:") {
        throw new Error(`Unsupported Redis URL protocol: ${url.protocol}`);
      }
      if (url.protocol === "rediss:") tls = o.tls ?? true;
      host = url.hostname || host;
      port = url.port ? Number(url.port) : port;
      if (url.username) username = decodeURIComponent(url.username);
      if (url.password) password = decodeURIComponent(url.password);
      if (url.pathname && url.pathname !== "/") {
        const parsedDb = Number(url.pathname.slice(1));
        if (!Number.isInteger(parsedDb) || parsedDb < 0) {
          throw new Error(`Invalid Redis database in URL: ${url.pathname}`);
        }
        db = parsedDb;
      }
    }
    return { host, port, ...(username ? { username } : {}), ...(password ? { password } : {}), db, tls };
  }

  private async establish(): Promise<void> {
    if (this.closed) throw new Error("Redis client is closed");
    const endpoint = this.resolvedEndpoint();
    const timeoutMs = this.options.connectTimeoutMs ?? 5_000;
    let socket: import("node:net").Socket;
    if (endpoint.tls) {
      const tlsOpts = typeof endpoint.tls === "object" ? endpoint.tls : {};
      const tlsModule = await import("node:tls");
      socket = tlsModule.connect({
        host: endpoint.host,
        port: endpoint.port,
        servername: tlsOpts.servername ?? endpoint.host,
        rejectUnauthorized: tlsOpts.rejectUnauthorized ?? true,
        ...(tlsOpts.ca !== undefined ? { ca: tlsOpts.ca } : {}),
      });
    } else {
      const netModule = await import("node:net");
      socket = netModule.createConnection({ host: endpoint.host, port: endpoint.port });
    }
    socket.setNoDelay(true);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error(`Redis connect timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      const readyEvent = endpoint.tls ? "secureConnect" : "connect";
      const onReady = (): void => {
        clearTimeout(timer);
        socket.off("error", onError);
        resolve();
      };
      const onError = (err: Error): void => {
        clearTimeout(timer);
        socket.off(readyEvent, onReady);
        reject(err);
      };
      socket.once(readyEvent, onReady);
      socket.once("error", onError);
    });

    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", (err: Error) => this.failAll(err));
    socket.on("close", () => {
      if (this.socket === socket) {
        this.socket = undefined;
        this.failAll(new Error("Redis connection closed"));
      }
    });
    this.socket = socket;

    try {
      if (endpoint.password !== undefined || endpoint.username !== undefined) {
        const authArgs =
          endpoint.username !== undefined
            ? ["AUTH", endpoint.username, endpoint.password ?? ""]
            : ["AUTH", endpoint.password ?? ""];
        await this.execute(authArgs);
      }
      if (endpoint.db > 0) {
        await this.execute(["SELECT", String(endpoint.db)]);
      }
    } catch (err) {
      socket.destroy();
      if (this.socket === socket) this.socket = undefined;
      throw err;
    }
  }

  private onData(chunk: Buffer): void {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    for (;;) {
      let parsed: RespParsed;
      try {
        parsed = parseResp(this.buffer, 0);
      } catch (err) {
        this.failAll(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      if (!parsed.complete) return;
      this.buffer = this.buffer.subarray(parsed.offset);
      const pending = this.pending.shift();
      if (!pending) continue;
      clearTimeout(pending.timer);
      if (parsed.value instanceof RespError) {
        pending.reject(parsed.value);
      } else {
        pending.resolve(parsed.value);
      }
    }
  }

  private failAll(err: Error): void {
    while (this.pending.length > 0) {
      const pending = this.pending.shift()!;
      clearTimeout(pending.timer);
      pending.reject(err);
    }
  }

  private execute(args: readonly string[]): Promise<unknown> {
    const socket = this.socket;
    if (!socket || socket.destroyed) {
      return Promise.reject(new Error("Redis connection is not established"));
    }
    const timeoutMs = this.options.commandTimeoutMs ?? 5_000;
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.pending.indexOf(entry);
        if (idx !== -1) this.pending.splice(idx, 1);
        socket.destroy();
        reject(new Error(`Redis command ${args[0]} timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      const entry: PendingReply = { resolve, reject, timer };
      this.pending.push(entry);
      socket.write(encodeCommand(args), (err) => {
        if (err) {
          const idx = this.pending.indexOf(entry);
          if (idx !== -1) this.pending.splice(idx, 1);
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  async command(args: readonly string[]): Promise<unknown> {
    await this.connect();
    return this.execute(args);
  }

  async close(): Promise<void> {
    this.closed = true;
    const socket = this.socket;
    this.socket = undefined;
    this.failAll(new Error("Redis client closed"));
    if (socket && !socket.destroyed) {
      await new Promise<void>((resolve) => {
        socket.once("close", () => resolve());
        socket.end();
        socket.destroy();
      });
    }
  }
}

export class RedisNonceStore implements AsyncNonceStore {
  private readonly client: RedisClient;
  private readonly keyPrefix: string;

  constructor(client: RedisClient, keyPrefix = "cxp:") {
    this.client = client;
    this.keyPrefix = keyPrefix.endsWith(":") ? `${keyPrefix}nonce:` : `${keyPrefix}:nonce:`;
  }

  async hasAndMark(key: string, expiresAtMs: number, nowMs: number): Promise<boolean> {
    const ttlMs = Math.max(1, Math.ceil(expiresAtMs - nowMs));
    const reply = await this.client.command([
      "SET",
      `${this.keyPrefix}${key}`,
      "1",
      "PX",
      String(ttlMs),
      "NX",
    ]);
    // NX returns OK when newly marked, nil when it already existed (replay).
    if (reply === "OK") return false;
    if (reply === null) return true;
    throw new Error(`Unexpected Redis SET NX reply: ${String(reply)}`);
  }
}

const VELOCITY_LUA = `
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
`;

export class RedisVelocityTracker implements AsyncVelocityTracker {
  private readonly client: RedisClient;
  private readonly keyPrefix: string;

  constructor(client: RedisClient, keyPrefix = "cxp:") {
    this.client = client;
    this.keyPrefix = keyPrefix.endsWith(":") ? `${keyPrefix}velocity:` : `${keyPrefix}:velocity:`;
  }

  async checkAndReserve(
    bucketKey: string,
    amountUsd: number,
    windowSeconds: number,
    maxWindowSpendUsd: number,
    maxCallsPerWindow: number,
    nowMs: number
  ): Promise<VelocityCheckResult> {
    const member = `${nowMs}|${amountUsd}|${randomBytes(6).toString("hex")}`;
    const reply = (await this.client.command([
      "EVAL",
      VELOCITY_LUA,
      "1",
      `${this.keyPrefix}${bucketKey}`,
      String(nowMs),
      String(windowSeconds * 1000),
      String(amountUsd),
      String(maxWindowSpendUsd),
      String(maxCallsPerWindow),
      member,
    ])) as (string | number | null)[];
    if (!Array.isArray(reply) || reply.length < 4) {
      throw new Error("Redis velocity EVAL returned an unexpected reply");
    }
    const allowed = Number(reply[0]) === 1;
    const reasonRaw = reply[1] === null ? "" : String(reply[1]);
    const currentSpendUsd = Number(reply[2]);
    const currentCalls = Number(reply[3]);
    if (!allowed && reasonRaw !== "velocity_call_cap_exceeded" && reasonRaw !== "velocity_spend_cap_exceeded") {
      throw new Error(`Redis velocity EVAL returned unexpected reason: ${reasonRaw}`);
    }
    return {
      allowed,
      ...(!allowed
        ? { reason: reasonRaw as "velocity_call_cap_exceeded" | "velocity_spend_cap_exceeded" }
        : {}),
      currentSpendUsd,
      currentCalls,
    };
  }
}

// ---------------------------------------------------------------------------
// gate-00 reservation + proof-mark store
// ---------------------------------------------------------------------------

const RESERVE_LUA = `
local prefix = ARGV[1]
local nowMs = tonumber(ARGV[2])
local create = ARGV[3] == '1'
local rid = ARGV[4]
local expiresMs = tonumber(ARGV[5])
local limitCount = tonumber(ARGV[6])
local expKey = prefix .. 'expiring'

-- Sweep reservations whose TTL elapsed: they resolve to committed.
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
`;

const RELEASE_LUA = `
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
`;

const COMMIT_LUA = `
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
`;

function parseAtMs(at: string): number {
  const ms = Date.parse(at);
  if (!Number.isFinite(ms)) throw new Error(`Invalid evaluation timestamp: ${at}`);
  return ms;
}

function parseReserveReply(reply: unknown, fallbackId: string): ReserveOutcome {
  if (!Array.isArray(reply) || reply.length === 0) {
    return { outcome: "unknown", creation: "unknown" };
  }
  const code = Number(reply[0]);
  if (code === 0) {
    return { outcome: "exhausted", limit_ids: reply.slice(1).map((x) => String(x)) };
  }
  if (code === 1) return { outcome: "available" };
  if (code === 2) {
    const rid = reply[1] !== undefined && reply[1] !== null ? String(reply[1]) : fallbackId;
    return { outcome: "available", reservation_id: rid };
  }
  return { outcome: "unknown", creation: "unknown" };
}

export class RedisToolGateStore implements AsyncToolGateStore {
  private readonly client: RedisClient;
  private readonly keyPrefix: string;

  constructor(client: RedisClient, keyPrefix = "cxp:") {
    this.client = client;
    this.keyPrefix = keyPrefix.endsWith(":") ? `${keyPrefix}tg:` : `${keyPrefix}:tg:`;
  }

  async checkAndReserve(request: ReserveRequest): Promise<ReserveOutcome> {
    let reply: unknown;
    try {
      const nowMs = parseAtMs(request.evaluation_time);
      const create = request.create_reservation;
      const reservationId = create ? `res-${randomBytes(9).toString("hex")}` : "";
      const expiresMs = nowMs + Math.max(1, Math.ceil(request.reservation_ttl * 1000));
      const args: string[] = [
        "EVAL",
        RESERVE_LUA,
        "0",
        this.keyPrefix,
        String(nowMs),
        create ? "1" : "0",
        reservationId,
        String(expiresMs),
        String(request.limits.length),
      ];
      for (const l of request.limits) {
        args.push(l.id, String(l.limit), String(l.requested_amount), String(l.committed), String(l.reserved));
      }
      reply = await this.client.command(args);
      return parseReserveReply(reply, reservationId);
    } catch {
      return { outcome: "unknown", creation: "unknown" };
    }
  }

  async releaseReservation(reservationId: string, at: string): Promise<ReleaseOutcome> {
    try {
      const reply = await this.client.command([
        "EVAL",
        RELEASE_LUA,
        "0",
        this.keyPrefix,
        reservationId,
        String(parseAtMs(at)),
      ]);
      return { confirmed: Number(reply) === 1 };
    } catch {
      return { confirmed: false };
    }
  }

  async commitReservation(reservationId: string): Promise<void> {
    try {
      await this.client.command(["EVAL", COMMIT_LUA, "0", this.keyPrefix, reservationId]);
    } catch {
      // The gate treats an unconfirmed commit failure as committed.
    }
  }

  async markProof(proofId: string): Promise<ProofMarkOutcome> {
    let reply: unknown;
    try {
      reply = await this.client.command(["SET", `${this.keyPrefix}proof:${proofId}`, "1", "NX"]);
    } catch {
      return { outcome: "unknown" };
    }
    if (reply === "OK") return { outcome: "marked" };
    if (reply === null) return { outcome: "already_consumed" };
    return { outcome: "failure" };
  }
}

export interface RedisStores {
  readonly client: RedisClient;
  readonly nonceStore: RedisNonceStore;
  readonly velocityTracker: RedisVelocityTracker;
  readonly toolGateStore: RedisToolGateStore;
  close(): Promise<void>;
}

export function createRedisStores(options: RedisStoreOptions = {}): RedisStores {
  const client = new RedisClient(options);
  const keyPrefix = options.keyPrefix ?? "cxp:";
  return {
    client,
    nonceStore: new RedisNonceStore(client, keyPrefix),
    velocityTracker: new RedisVelocityTracker(client, keyPrefix),
    toolGateStore: new RedisToolGateStore(client, keyPrefix),
    close: () => client.close(),
  };
}
