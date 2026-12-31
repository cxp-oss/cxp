/**
 * Minimal PostgreSQL v3 wire-protocol client (zero third-party dependencies).
 * Supports trust, cleartext, MD5 and SCRAM-SHA-256 auth, optional TLS upgrade,
 * and parameterized extended-query execution.
 */
import {
  createHash,
  createHmac,
  pbkdf2Sync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { createConnection as netConnect, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";

export interface PostgresTlsOptions {
  readonly rejectUnauthorized?: boolean;
  readonly ca?: string | Buffer;
  readonly servername?: string;
}

export interface PostgresStoreOptions {
  /** e.g. postgres://user:password@host:5432/dbname?sslmode=require */
  readonly connectionString?: string;
  readonly host?: string;
  readonly port?: number;
  readonly user?: string;
  readonly database?: string;
  readonly password?: string;
  readonly ssl?: boolean | PostgresTlsOptions;
  /** Optional schema for cxp_nonces / cxp_velocity_events. */
  readonly schema?: string;
  /** Create tables/indexes on connect. Default: true. */
  readonly initSchema?: boolean;
  readonly connectTimeoutMs?: number;
  readonly queryTimeoutMs?: number;
}

export interface PgQueryResult {
  readonly rows: readonly (readonly (string | null)[])[];
  readonly commandTag: string;
}

export type PgQueryFn = (sql: string, params?: readonly string[]) => Promise<PgQueryResult>;

interface ActiveQuery {
  readonly rows: (string | null)[][];
  commandTag: string;
  error: Error | undefined;
  readonly resolve: (result: PgQueryResult) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
}

interface ScramState {
  readonly clientFirstBare: string;
  readonly clientNonce: string;
  expectedServerSignature?: Buffer;
}

const PROTOCOL_V3 = 196608;

function cstring(value: string): Buffer {
  return Buffer.concat([Buffer.from(value, "utf8"), Buffer.from([0])]);
}

function readCString(buf: Buffer, offset: number): { readonly value: string; readonly next: number } {
  const end = buf.indexOf(0, offset);
  if (end === -1) throw new Error("Unterminated PostgreSQL cstring");
  return { value: buf.toString("utf8", offset, end), next: end + 1 };
}

function encodeMessage(typeByte: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = typeByte;
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

function encodeStartup(params: Readonly<Record<string, string>>): Buffer {
  const parts: Buffer[] = [];
  parts.push(Buffer.alloc(4));
  const proto = Buffer.alloc(4);
  proto.writeInt32BE(PROTOCOL_V3, 0);
  parts.push(proto);
  for (const [k, v] of Object.entries(params)) {
    parts.push(cstring(k), cstring(v));
  }
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  body.writeInt32BE(body.length, 0);
  return body;
}

function parseErrorResponse(payload: Buffer): Error {
  let offset = 0;
  let severity = "ERROR";
  let code = "";
  let message = "";
  while (offset < payload.length) {
    const fieldType = payload[offset]!;
    offset += 1;
    if (fieldType === 0) break;
    const read = readCString(payload, offset);
    offset = read.next;
    const value = read.value;
    if (fieldType === 83) severity = value; // S
    if (fieldType === 67) code = value; // C
    if (fieldType === 77) message = value; // M
  }
  const err = new Error(`PostgreSQL ${severity} ${code}: ${message}`.trim());
  err.name = "PgError";
  return err;
}

function parseScramAttrs(message: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of message.split(",")) {
    const eq = part.indexOf("=");
    if (eq > 0) out[part.slice(0, eq)] = part.slice(eq + 1);
  }
  return out;
}

function decodeBase64Strict(value: string): Buffer | null {
  if (
    value.length === 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\s\S])/.test(value)
  ) {
    return null;
  }
  try {
    const buf = Buffer.from(value, "base64");
    return buf.toString("base64") === value ? buf : null;
  } catch {
    return null;
  }
}

function hmacSha256(key: Buffer, data: Buffer | string): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function xorBuffers(a: Buffer, b: Buffer): Buffer {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

interface ResolvedPgEndpoint {
  readonly host: string;
  readonly port: number;
  readonly user: string;
  readonly database: string;
  readonly password: string;
  readonly ssl: boolean | PostgresTlsOptions;
}

export class PgClient {
  private readonly options: PostgresStoreOptions;
  private socket: Socket | undefined;
  private buffer: Buffer = Buffer.alloc(0);
  private ready = false;
  private closed = false;
  private connecting: Promise<void> | undefined;
  private startup: { resolve: () => void; reject: (err: Error) => void } | undefined;
  private scram: ScramState | undefined;
  private scramFinalOk = false;
  private active: ActiveQuery | undefined;
  private chain: Promise<void> = Promise.resolve();

  constructor(options: PostgresStoreOptions) {
    this.options = options;
  }

  private resolveEndpoint(): ResolvedPgEndpoint {
    const o = this.options;
    let host = o.host ?? "127.0.0.1";
    let port = o.port ?? 5432;
    let user = o.user ?? process.env.PGUSER ?? process.env.USER ?? "postgres";
    let database = o.database ?? user;
    let password = o.password ?? process.env.PGPASSWORD ?? "";
    let ssl: boolean | PostgresTlsOptions = o.ssl ?? false;
    if (o.connectionString) {
      const url = new URL(o.connectionString);
      if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") {
        throw new Error(`Unsupported PostgreSQL URL protocol: ${url.protocol}`);
      }
      host = url.hostname || host;
      port = url.port ? Number(url.port) : port;
      if (url.username) user = decodeURIComponent(url.username);
      if (url.pathname && url.pathname !== "/") database = decodeURIComponent(url.pathname.slice(1));
      if (url.password) password = decodeURIComponent(url.password);
      const sslmode = url.searchParams.get("sslmode");
      if (o.ssl === undefined && sslmode !== null && sslmode !== "disable") {
        ssl = sslmode === "verify-full" || sslmode === "verify-ca" ? true : { rejectUnauthorized: false };
      }
    }
    return { host, port, user, database, password, ssl };
  }

  private async enqueue<T>(fn: () => Promise<T>): Promise<T> {
    if (this.closed) throw new Error("PostgreSQL client is closed");
    const run = this.chain.then(fn, fn);
    this.chain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private async openSocket(): Promise<void> {
    const endpoint = this.resolveEndpoint();
    const timeoutMs = this.options.connectTimeoutMs ?? 5_000;
    const raw = netConnect({ host: endpoint.host, port: endpoint.port });
    raw.setNoDelay(true);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        raw.destroy();
        reject(new Error(`PostgreSQL connect timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      raw.once("connect", () => {
        clearTimeout(timer);
        raw.off("error", onError);
        resolve();
      });
      const onError = (err: Error): void => {
        clearTimeout(timer);
        reject(err);
      };
      raw.once("error", onError);
    });

    let socket: Socket = raw;
    if (endpoint.ssl) {
      const sslOpts = typeof endpoint.ssl === "object" ? endpoint.ssl : {};
      const request = Buffer.alloc(8);
      request.writeInt32BE(8, 0);
      request.writeInt32BE(80877103, 4);
      raw.write(request);
      const reply = await new Promise<Buffer>((resolve, reject) => {
        let timer: NodeJS.Timeout;
        const cleanup = (): void => {
          clearTimeout(timer);
          raw.off("data", onData);
          raw.off("error", onError);
        };
        const onData = (chunk: Buffer): void => {
          cleanup();
          resolve(chunk);
        };
        const onError = (err: Error): void => {
          cleanup();
          reject(err);
        };
        timer = setTimeout(() => {
          cleanup();
          raw.destroy();
          reject(new Error("PostgreSQL SSL negotiation timed out"));
        }, timeoutMs);
        raw.once("data", onData);
        raw.once("error", onError);
      });
      if (reply[0] !== 83) {
        raw.destroy();
        throw new Error("PostgreSQL server refused TLS (SSLRequest)");
      }
      raw.removeAllListeners("data");
      socket = tlsConnect({
        socket: raw,
        servername: sslOpts.servername ?? endpoint.host,
        rejectUnauthorized: sslOpts.rejectUnauthorized ?? true,
        ...(sslOpts.ca !== undefined ? { ca: sslOpts.ca } : {}),
      });
      await new Promise<void>((resolve, reject) => {
        let timer: NodeJS.Timeout;
        const cleanup = (): void => {
          clearTimeout(timer);
          socket.off("secureConnect", onSecure);
          socket.off("error", onError);
        };
        const onSecure = (): void => {
          cleanup();
          resolve();
        };
        const onError = (err: Error): void => {
          cleanup();
          reject(err);
        };
        timer = setTimeout(() => {
          cleanup();
          socket.destroy();
          reject(new Error(`PostgreSQL TLS handshake timed out after ${timeoutMs} ms`));
        }, timeoutMs);
        socket.once("secureConnect", onSecure);
        socket.once("error", onError);
      });
    }

    this.socket = socket;
    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", (err: Error) => {
      this.failConnection(err);
    });
    socket.on("close", () => {
      if (this.socket === socket) {
        this.failConnection(new Error("PostgreSQL connection closed"));
      }
    });

    const startupPromise = new Promise<void>((resolve, reject) => {
      this.startup = { resolve, reject };
    });
    socket.write(
      encodeStartup({
        user: endpoint.user,
        database: endpoint.database,
        client_encoding: "UTF8",
        application_name: "cxp-gate-store",
      })
    );
    const startupTimer = setTimeout(() => {
      this.failConnection(new Error(`PostgreSQL startup timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    try {
      await startupPromise;
    } finally {
      clearTimeout(startupTimer);
    }
    this.ready = true;
  }

  private onData(chunk: Buffer): void {
    const MAX_FRAME_BYTES = 64 * 1024 * 1024;
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    for (;;) {
      if (this.buffer.length < 5) return;
      const typeByte = this.buffer[0]!;
      const length = this.buffer.readInt32BE(1);
      if (length < 4 || length > MAX_FRAME_BYTES) {
        this.failConnection(new Error(`Invalid PostgreSQL frame length: ${length}`));
        return;
      }
      const total = 1 + length;
      if (this.buffer.length < total) return;
      const payload = this.buffer.subarray(5, total);
      this.buffer = this.buffer.subarray(total);
      try {
        this.handleMessage(typeByte, payload);
      } catch (err) {
        this.failConnection(err instanceof Error ? err : new Error(String(err)));
        return;
      }
    }
  }

  private handleMessage(typeByte: number, payload: Buffer): void {
    const type = String.fromCharCode(typeByte);
    if (this.startup !== undefined) {
      if (type === "E") {
        const err = parseErrorResponse(payload);
        const startup = this.startup;
        this.startup = undefined;
        startup.reject(err);
        return;
      }
      if (type === "R") {
        this.handleAuth(payload);
        return;
      }
      if (type === "Z") {
        if (this.scram !== undefined && !this.scramFinalOk) {
          throw new Error("PostgreSQL SCRAM authentication did not complete mutual verification");
        }
        const startup = this.startup;
        this.startup = undefined;
        startup.resolve();
        return;
      }
      // ParameterStatus, BackendKeyData, NoticeResponse are ignored during startup.
      return;
    }

    const active = this.active;
    if (active === undefined) return;
    if (type === "D") {
      if (payload.length < 2) {
        throw new Error("Truncated PostgreSQL DataRow");
      }
      const count = payload.readUInt16BE(0);
      let offset = 2;
      const row: (string | null)[] = [];
      for (let i = 0; i < count; i++) {
        if (offset + 4 > payload.length) {
          throw new Error("Truncated PostgreSQL DataRow column length");
        }
        const len = payload.readInt32BE(offset);
        offset += 4;
        if (len === -1) {
          row.push(null);
        } else {
          if (len < 0 || offset + len > payload.length) {
            throw new Error("Invalid PostgreSQL DataRow column length");
          }
          row.push(payload.toString("utf8", offset, offset + len));
          offset += len;
        }
      }
      active.rows.push(row);
      return;
    }
    if (type === "C") {
      active.commandTag = readCString(payload, 0).value;
      return;
    }
    if (type === "E") {
      active.error = parseErrorResponse(payload);
      return;
    }
    if (type === "Z") {
      clearTimeout(active.timer);
      this.active = undefined;
      if (active.error !== undefined) active.reject(active.error);
      else active.resolve({ rows: active.rows, commandTag: active.commandTag });
    }
  }

  private writeMessage(typeByte: number, payload: Buffer): void {
    if (!this.socket || this.socket.destroyed) throw new Error("PostgreSQL socket is not connected");
    this.socket.write(encodeMessage(typeByte, payload));
  }

  private handleAuth(payload: Buffer): void {
    if (payload.length < 4) {
      throw new Error("Truncated PostgreSQL authentication frame");
    }
    const subtype = payload.readInt32BE(0);
    const endpoint = this.resolveEndpoint();
    if (subtype === 0) return; // AuthenticationOk
    if (subtype === 3) {
      this.writeMessage(112, cstring(endpoint.password));
      return;
    }
    if (subtype === 5) {
      if (payload.length < 8) {
        throw new Error("Truncated PostgreSQL MD5 salt");
      }
      const salt = payload.subarray(4, 8);
      const inner = createHash("md5")
        .update(`${endpoint.password}${endpoint.user}`)
        .digest("hex");
      const outer = createHash("md5")
        .update(Buffer.concat([Buffer.from(inner, "utf8"), salt]))
        .digest("hex");
      this.writeMessage(112, cstring(`md5${outer}`));
      return;
    }
    if (subtype === 10) {
      const mechanisms = payload.toString("utf8", 4).split("\0").filter((s) => s.length > 0);
      if (!mechanisms.includes("SCRAM-SHA-256")) {
        throw new Error(`PostgreSQL SCRAM-SHA-256 unavailable; server offered: ${mechanisms.join(", ")}`);
      }
      const clientNonce = randomBytes(18).toString("base64");
      const escapedUser = endpoint.user.replace(/=/g, "=3D").replace(/,/g, "=2C");
      const clientFirstBare = `n=${escapedUser},r=${clientNonce}`;
      this.scram = { clientFirstBare, clientNonce };
      this.scramFinalOk = false;
      const clientFirst = `n,,${clientFirstBare}`;
      const len = Buffer.alloc(4);
      len.writeInt32BE(Buffer.byteLength(clientFirst, "utf8"), 0);
      this.writeMessage(
        112,
        Buffer.concat([cstring("SCRAM-SHA-256"), len, Buffer.from(clientFirst, "utf8")])
      );
      return;
    }
    if (subtype === 11) {
      if (!this.scram) throw new Error("PostgreSQL SCRAM continue received before initial response");
      const serverFirst = payload.toString("utf8", 4);
      const attrs = parseScramAttrs(serverFirst);
      const combinedNonce = attrs.r ?? "";
      const saltB64 = attrs.s;
      const iterRaw = attrs.i;
      if (
        !combinedNonce.startsWith(this.scram.clientNonce) ||
        combinedNonce.length <= this.scram.clientNonce.length ||
        !saltB64 ||
        !iterRaw
      ) {
        throw new Error("PostgreSQL SCRAM server-first message is invalid");
      }
      if (!/^[0-9]+(?![\s\S])/.test(iterRaw)) {
        throw new Error("PostgreSQL SCRAM iteration count is invalid");
      }
      const iterations = Number.parseInt(iterRaw, 10);
      if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1_000_000) {
        throw new Error("PostgreSQL SCRAM iteration count is invalid");
      }
      const saltBytes = Buffer.from(saltB64, "base64");
      if (saltBytes.length === 0) {
        throw new Error("PostgreSQL SCRAM server-first message is invalid");
      }
      const saltedPassword = pbkdf2Sync(
        endpoint.password,
        saltBytes,
        iterations,
        32,
        "sha256"
      );
      const clientKey = hmacSha256(saltedPassword, "Client Key");
      const storedKey = createHash("sha256").update(clientKey).digest();
      const clientFinalWithoutProof = `c=biws,r=${combinedNonce}`;
      const authMessage = `${this.scram.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`;
      const clientSignature = hmacSha256(storedKey, authMessage);
      const clientProof = xorBuffers(clientKey, clientSignature);
      const serverKey = hmacSha256(saltedPassword, "Server Key");
      this.scram.expectedServerSignature = hmacSha256(serverKey, authMessage);
      const clientFinal = `${clientFinalWithoutProof},p=${clientProof.toString("base64")}`;
      this.writeMessage(112, Buffer.from(clientFinal, "utf8"));
      return;
    }
    if (subtype === 12) {
      if (!this.scram) {
        throw new Error("PostgreSQL SCRAM final received before initial response");
      }
      const serverFinal = payload.toString("utf8", 4);
      const attrs = parseScramAttrs(serverFinal);
      if (attrs.e) throw new Error(`PostgreSQL SCRAM authentication failed: ${attrs.e}`);
      const expected = this.scram.expectedServerSignature;
      if (!expected || !attrs.v) throw new Error("PostgreSQL SCRAM server signature missing");
      const actual = decodeBase64Strict(attrs.v);
      if (actual === null) throw new Error("PostgreSQL SCRAM server signature invalid");
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
        throw new Error("PostgreSQL SCRAM server signature mismatch");
      }
      this.scramFinalOk = true;
      return;
    }
    throw new Error(`Unsupported PostgreSQL authentication method: ${subtype}`);
  }

  private failConnection(err: Error): void {
    this.ready = false;
    if (this.startup !== undefined) {
      const startup = this.startup;
      this.startup = undefined;
      startup.reject(err);
    }
    if (this.active !== undefined) {
      const active = this.active;
      this.active = undefined;
      clearTimeout(active.timer);
      active.reject(err);
    }
    if (this.socket && !this.socket.destroyed) this.socket.destroy();
    this.socket = undefined;
  }

  private schemaPrefix(): string {
    const schema = this.options.schema;
    if (!schema) return "";
    if (!/^[A-Za-z_][A-Za-z0-9_]*(?![\s\S])/.test(schema)) {
      throw new Error(`Invalid PostgreSQL schema identifier: ${schema}`);
    }
    return `"${schema}".`;
  }

  private async connectAndInit(): Promise<void> {
    if (this.socket !== undefined && !this.socket.destroyed && this.ready) return;
    if (this.connecting !== undefined) return this.connecting;
    this.connecting = (async () => {
      this.buffer = Buffer.alloc(0);
      this.scram = undefined;
      this.scramFinalOk = false;
      try {
        await this.openSocket();
        if (this.options.initSchema !== false) {
          const ns = this.schemaPrefix();
          const ddl = [
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_nonces (nonce_key text PRIMARY KEY, expires_at_ms bigint NOT NULL)`,
            `CREATE INDEX IF NOT EXISTS cxp_nonces_expires_idx ON ${ns}cxp_nonces (expires_at_ms)`,
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_velocity_events (id bigserial PRIMARY KEY, bucket_key text NOT NULL, ts_ms bigint NOT NULL, amount_usd double precision NOT NULL)`,
            `CREATE INDEX IF NOT EXISTS cxp_velocity_bucket_ts_idx ON ${ns}cxp_velocity_events (bucket_key, ts_ms)`,
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_tg_windows (limit_id text PRIMARY KEY, committed double precision NOT NULL, reserved double precision NOT NULL)`,
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_tg_reservations (reservation_id text PRIMARY KEY, created_ms bigint NOT NULL, expires_ms bigint NOT NULL)`,
            `CREATE INDEX IF NOT EXISTS cxp_tg_reservations_expires_idx ON ${ns}cxp_tg_reservations (expires_ms)`,
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_tg_reservation_limits (reservation_id text NOT NULL, limit_id text NOT NULL, requested_amount double precision NOT NULL, PRIMARY KEY (reservation_id, limit_id))`,
            `CREATE TABLE IF NOT EXISTS ${ns}cxp_tg_proofs (proof_id text PRIMARY KEY)`,
          ];
          for (const sql of ddl) {
            await this.roundTrip(sql, []);
          }
        }
      } catch (err) {
        this.ready = false;
        const socket = this.socket;
        this.socket = undefined;
        if (socket && !socket.destroyed) socket.destroy();
        throw err;
      }
    })().finally(() => {
      this.connecting = undefined;
    });
    return this.connecting;
  }

  private roundTrip(sql: string, params: readonly string[]): Promise<PgQueryResult> {
    return new Promise<PgQueryResult>((resolve, reject) => {
      const socket = this.socket;
      if (!socket || socket.destroyed || !this.ready) {
        reject(new Error("PostgreSQL connection is not ready"));
        return;
      }
      const timeoutMs = this.options.queryTimeoutMs ?? 10_000;
      const parsePayload = Buffer.concat([cstring(""), cstring(sql), Buffer.from([0, 0])]);
      const bindParts: Buffer[] = [cstring(""), cstring(""), Buffer.from([0, 0])];
      const count = Buffer.alloc(2);
      count.writeInt16BE(params.length, 0);
      bindParts.push(count);
      for (const param of params) {
        const bytes = Buffer.from(param, "utf8");
        const len = Buffer.alloc(4);
        len.writeInt32BE(bytes.length, 0);
        bindParts.push(len, bytes);
      }
      bindParts.push(Buffer.from([0, 0]));
      const describePayload = Buffer.concat([Buffer.from("P"), cstring("")]);
      const executePayload = Buffer.concat([cstring(""), Buffer.alloc(4)]);
      const envelope = (typeByte: number, payload: Buffer): Buffer =>
        encodeMessage(typeByte, payload);

      const timer = setTimeout(() => {
        const active = this.active;
        this.active = undefined;
        if (active !== undefined) {
          clearTimeout(active.timer);
          active.reject(new Error(`PostgreSQL query timed out after ${timeoutMs} ms`));
        }
        this.failConnection(new Error("PostgreSQL query timeout"));
      }, timeoutMs);
      this.active = {
        rows: [],
        commandTag: "",
        error: undefined,
        resolve,
        reject,
        timer,
      };
      socket.write(
        Buffer.concat([
          envelope(80, parsePayload),
          envelope(66, Buffer.concat(bindParts)),
          envelope(68, describePayload),
          envelope(69, executePayload),
          envelope(83, Buffer.alloc(0)),
        ]),
        (err) => {
          if (err) this.failConnection(err);
        }
      );
    });
  }

  query(sql: string, params: readonly string[] = []): Promise<PgQueryResult> {
    return this.enqueue(async () => {
      await this.connectAndInit();
      return this.roundTrip(sql, params);
    });
  }

  transaction<T>(fn: (q: PgQueryFn) => Promise<T>): Promise<T> {
    return this.enqueue(async () => {
      await this.connectAndInit();
      const q: PgQueryFn = (sql, params = []) => this.roundTrip(sql, params);
      await q("BEGIN");
      try {
        const result = await fn(q);
        await q("COMMIT");
        return result;
      } catch (err) {
        try {
          await q("ROLLBACK");
        } catch {
          // preserve the original failure
        }
        throw err;
      }
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    this.ready = false;
    const socket = this.socket;
    this.socket = undefined;
    this.failConnection(new Error("PostgreSQL client closed"));
    if (socket && !socket.destroyed) {
      await new Promise<void>((resolve) => {
        socket.once("close", () => resolve());
        socket.end();
        socket.destroy();
      });
    }
  }
}
