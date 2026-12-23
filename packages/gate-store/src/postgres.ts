/**
 * PostgreSQL distributed nonce and velocity stores over the v3 wire protocol.
 *
 * Atomicity:
 *  - nonce replay marking is one `INSERT ... ON CONFLICT DO UPDATE ... RETURNING`
 *  - velocity check-and-reserve runs in a transaction guarded by a per-bucket
 *    `pg_advisory_xact_lock`.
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
import {
  PgClient,
  type PgQueryFn,
  type PostgresStoreOptions,
  type PostgresTlsOptions,
} from "./postgres-client.ts";

export type { PostgresStoreOptions, PostgresTlsOptions };

export class PostgresNonceStore implements AsyncNonceStore {
  private readonly client: PgClient;
  private readonly ns: string;

  constructor(client: PgClient, schema?: string) {
    this.client = client;
    this.ns = schemaPrefix(schema);
  }

  async hasAndMark(key: string, expiresAtMs: number, nowMs: number): Promise<boolean> {
    const result = await this.client.query(
      `INSERT INTO ${this.ns}cxp_nonces AS n (nonce_key, expires_at_ms) VALUES ($1, $2) ` +
        `ON CONFLICT (nonce_key) DO UPDATE SET expires_at_ms = EXCLUDED.expires_at_ms ` +
        `WHERE n.expires_at_ms <= $3 RETURNING 1`,
      [key, String(Math.ceil(expiresAtMs)), String(Math.floor(nowMs))]
    );
    // A returned row means this call inserted or refreshed an expired nonce (newly marked).
    // Zero rows means an unexpired nonce already existed (replay).
    return result.rows.length === 0;
  }
}

export class PostgresVelocityTracker implements AsyncVelocityTracker {
  private readonly client: PgClient;
  private readonly ns: string;

  constructor(client: PgClient, schema?: string) {
    this.client = client;
    this.ns = schemaPrefix(schema);
  }

  async checkAndReserve(
    bucketKey: string,
    amountUsd: number,
    windowSeconds: number,
    maxWindowSpendUsd: number,
    maxCallsPerWindow: number,
    nowMs: number
  ): Promise<VelocityCheckResult> {
    const cutoff = nowMs - windowSeconds * 1000;
    return this.client.transaction(async (q) => {
      await q("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [bucketKey]);
      await q(
        `DELETE FROM ${this.ns}cxp_velocity_events WHERE bucket_key = $1 AND ts_ms <= $2`,
        [bucketKey, String(cutoff)]
      );
      const totals = await q(
        `SELECT COALESCE(SUM(amount_usd), 0)::text AS spend, COUNT(*)::text AS calls ` +
          `FROM ${this.ns}cxp_velocity_events WHERE bucket_key = $1 AND ts_ms > $2`,
        [bucketKey, String(cutoff)]
      );
      const row = totals.rows[0] ?? ["0", "0"];
      const currentSpendUsd = Number(row[0] ?? "0");
      const currentCalls = Number(row[1] ?? "0");

      if (currentCalls + 1 > maxCallsPerWindow) {
        return {
          allowed: false,
          reason: "velocity_call_cap_exceeded",
          currentSpendUsd,
          currentCalls,
        };
      }
      if (currentSpendUsd + amountUsd > maxWindowSpendUsd + 1e-9) {
        return {
          allowed: false,
          reason: "velocity_spend_cap_exceeded",
          currentSpendUsd,
          currentCalls,
        };
      }
      await q(
        `INSERT INTO ${this.ns}cxp_velocity_events (bucket_key, ts_ms, amount_usd) VALUES ($1, $2, $3)`,
        [bucketKey, String(nowMs), String(amountUsd)]
      );
      return {
        allowed: true,
        currentSpendUsd: currentSpendUsd + amountUsd,
        currentCalls: currentCalls + 1,
      };
    });
  }
}

export class PostgresToolGateStore implements AsyncToolGateStore {
  private readonly client: PgClient;
  private readonly ns: string;

  constructor(client: PgClient, schema?: string) {
    this.client = client;
    this.ns = schemaPrefix(schema);
  }

  private async applyReservation(
    q: PgQueryFn,
    reservationId: string,
    asCommit: boolean
  ): Promise<boolean> {
    const limits = await q(
      `SELECT limit_id, requested_amount::text FROM ${this.ns}cxp_tg_reservation_limits WHERE reservation_id = $1`,
      [reservationId]
    );
    if (limits.rows.length === 0) return false;
    for (const row of limits.rows) {
      const lid = String(row[0] ?? "");
      const amt = Number(row[1] ?? "0");
      if (asCommit) {
        await q(
          `UPDATE ${this.ns}cxp_tg_windows ` +
            `SET reserved = GREATEST(0, reserved - $2::double precision), ` +
            `committed = committed + $2::double precision WHERE limit_id = $1`,
          [lid, String(amt)]
        );
      } else {
        await q(
          `UPDATE ${this.ns}cxp_tg_windows ` +
            `SET reserved = GREATEST(0, reserved - $2::double precision) WHERE limit_id = $1`,
          [lid, String(amt)]
        );
      }
    }
    await q(`DELETE FROM ${this.ns}cxp_tg_reservation_limits WHERE reservation_id = $1`, [reservationId]);
    await q(`DELETE FROM ${this.ns}cxp_tg_reservations WHERE reservation_id = $1`, [reservationId]);
    return true;
  }

  private async sweepExpired(q: PgQueryFn, nowMs: number): Promise<void> {
    const expired = await q(
      `SELECT reservation_id FROM ${this.ns}cxp_tg_reservations WHERE expires_ms <= $1`,
      [String(nowMs)]
    );
    for (const row of expired.rows) {
      await this.applyReservation(q, String(row[0] ?? ""), true);
    }
  }

  async checkAndReserve(request: ReserveRequest): Promise<ReserveOutcome> {
    let nowMs: number;
    try {
      nowMs = parseAtMs(request.evaluation_time);
    } catch {
      return { outcome: "unknown", creation: "unknown" };
    }
    try {
      return await this.client.transaction(async (q) => {
        await q("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["cxp:toolgate"]);
        await this.sweepExpired(q, nowMs);
        const exhausted: string[] = [];
        const seeds: { lid: string; committed: number; reserved: number; requested: number; exists: boolean }[] = [];
        for (const l of request.limits) {
          const found = await q(
            `SELECT committed::text, reserved::text FROM ${this.ns}cxp_tg_windows WHERE limit_id = $1`,
            [l.id]
          );
          let committed = l.committed;
          let reserved = l.reserved;
          let exists = false;
          if (found.rows.length > 0) {
            const row = found.rows[0]!;
            committed = Number(row[0] ?? "0");
            reserved = Number(row[1] ?? "0");
            exists = true;
          }
          seeds.push({ lid: l.id, committed, reserved, requested: l.requested_amount, exists });
          if (committed + reserved + l.requested_amount > l.limit) {
            exhausted.push(l.id);
          }
        }
        if (exhausted.length > 0) {
          return { outcome: "exhausted", limit_ids: exhausted };
        }
        if (!request.create_reservation) {
          return { outcome: "available" };
        }
        const reservationId = `res-${randomBytes(9).toString("hex")}`;
        const expiresMs = nowMs + Math.max(1, Math.ceil(request.reservation_ttl * 1000));
        for (const s of seeds) {
          if (s.exists) {
            await q(
              `UPDATE ${this.ns}cxp_tg_windows ` +
                `SET reserved = reserved + $2::double precision WHERE limit_id = $1`,
              [s.lid, String(s.requested)]
            );
          } else {
            await q(
              `INSERT INTO ${this.ns}cxp_tg_windows (limit_id, committed, reserved) VALUES ($1, $2, $3) ` +
                `ON CONFLICT (limit_id) DO UPDATE SET reserved = cxp_tg_windows.reserved + $4::double precision`,
              [s.lid, String(s.committed), String(s.reserved + s.requested), String(s.requested)]
            );
          }
        }
        await q(
          `INSERT INTO ${this.ns}cxp_tg_reservations (reservation_id, created_ms, expires_ms) VALUES ($1, $2, $3)`,
          [reservationId, String(nowMs), String(expiresMs)]
        );
        for (const s of seeds) {
          await q(
            `INSERT INTO ${this.ns}cxp_tg_reservation_limits (reservation_id, limit_id, requested_amount) VALUES ($1, $2, $3)`,
            [reservationId, s.lid, String(s.requested)]
          );
        }
        return { outcome: "available", reservation_id: reservationId };
      });
    } catch {
      return { outcome: "unknown", creation: "unknown" };
    }
  }

  async releaseReservation(reservationId: string, at: string): Promise<ReleaseOutcome> {
    let nowMs: number;
    try {
      nowMs = parseAtMs(at);
    } catch {
      return { confirmed: false };
    }
    try {
      return await this.client.transaction(async (q) => {
        await q("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["cxp:toolgate"]);
        const found = await q(
          `SELECT expires_ms::text FROM ${this.ns}cxp_tg_reservations WHERE reservation_id = $1`,
          [reservationId]
        );
        if (found.rows.length === 0) return { confirmed: false };
        const expiresMs = Number(found.rows[0]![0] ?? "0");
        const asCommit = expiresMs <= nowMs;
        await this.applyReservation(q, reservationId, asCommit);
        return { confirmed: !asCommit };
      });
    } catch {
      return { confirmed: false };
    }
  }

  async commitReservation(reservationId: string, _at: string): Promise<void> {
    try {
      await this.client.transaction(async (q) => {
        await q("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["cxp:toolgate"]);
        await this.applyReservation(q, reservationId, true);
      });
    } catch {
      // The gate treats an unconfirmed commit failure as committed.
    }
  }

  async markProof(proofId: string, _at: string): Promise<ProofMarkOutcome> {
    try {
      const result = await this.client.query(
        `INSERT INTO ${this.ns}cxp_tg_proofs (proof_id) VALUES ($1) ` +
          `ON CONFLICT (proof_id) DO NOTHING RETURNING 1`,
        [proofId]
      );
      return result.rows.length > 0 ? { outcome: "marked" } : { outcome: "already_consumed" };
    } catch {
      return { outcome: "unknown" };
    }
  }
}

function parseAtMs(at: string): number {
  const ms = Date.parse(at);
  if (!Number.isFinite(ms)) throw new Error(`Invalid evaluation timestamp: ${at}`);
  return ms;
}

export interface PostgresStores {
  readonly client: PgClient;
  readonly nonceStore: PostgresNonceStore;
  readonly velocityTracker: PostgresVelocityTracker;
  readonly toolGateStore: PostgresToolGateStore;
  close(): Promise<void>;
}

export function createPostgresStores(options: PostgresStoreOptions = {}): PostgresStores {
  if (options.schema !== undefined) schemaPrefix(options.schema);
  const client = new PgClient(options);
  return {
    client,
    nonceStore: new PostgresNonceStore(client, options.schema),
    velocityTracker: new PostgresVelocityTracker(client, options.schema),
    toolGateStore: new PostgresToolGateStore(client, options.schema),
    close: () => client.close(),
  };
}

function schemaPrefix(schema?: string): string {
  if (!schema) return "";
  if (!/^[A-Za-z_][A-Za-z0-9_]*(?![\s\S])/.test(schema)) {
    throw new Error(`Invalid PostgreSQL schema identifier: ${schema}`);
  }
  return `"${schema}".`;
}
