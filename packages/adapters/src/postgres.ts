/**
 * PostgreSQL / SQL driver execution-sink enforcement.
 *
 * No `pg` or driver package import is required. CXP sits at the query choke
 * point (`query(sql, params)` on a client, or a bare query function) and
 * evaluates a deterministic SQL call before any statement reaches the socket.
 * Denied calls throw `CxpAdapterDeniedError` and never run.
 *
 * SQL verb policy reuses the gate's normalized SQL predicates
 * (`normalizeSqlForPolicy`) so comments, quoting and whitespace cannot hide a
 * destructive verb:
 *   - `allowSql: "read"`  -> SELECT/WITH only, destructive DDL/DML rejected
 *   - `allowSql: "write"` -> SELECT/WITH/INSERT/UPDATE/DELETE/MERGE/REPLACE
 *   - `allowSql: "ddl"`   -> unrestricted verb allowlist (still gate-scoped)
 */
import {
  lookupToolPolicyContract,
  type ArgumentPredicate,
  type ExecutionMandate,
  type GateEvaluationResult,
  type ToolPolicyContract,
} from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export type PostgresSqlMode = "read" | "write" | "ddl";

export const CXP_POSTGRES_CALL_RPC_ID = "cxp_postgres_call";
export const DEFAULT_POSTGRES_TOOL = "postgres.query";

export interface PostgresQueryCall {
  readonly sql: string;
  readonly params: readonly unknown[];
}

export interface PostgresQueryFn<TResult = unknown> {
  (sql: string, params?: readonly unknown[]): TResult | Promise<TResult>;
}

export interface PostgresClientLike {
  query(sql: string, params?: readonly unknown[]): unknown;
  transaction?(fn: (query: PostgresQueryFn) => unknown): unknown;
}

export interface PostgresPayloadOptions {
  readonly toolName?: string;
  readonly env?: string;
  readonly maxRows?: number;
  readonly database?: string;
}

export interface PostgresAdapterOptions extends AdapterGateOptions, PostgresPayloadOptions {
  readonly allowSql?: PostgresSqlMode;
  /**
   * Resolve a detached CXP mandate for this query (e.g. from a serialized
   * envelope). When omitted the adapter mints a mandate from the configured
   * agent key. Replayed mandates are rejected with `mandate_replay_detected`.
   */
  readonly resolveMandate?: (
    call: PostgresQueryCall
  ) => ExecutionMandate | undefined | Promise<ExecutionMandate | undefined>;
}

const SQL_READ_FORBIDDEN =
  "\\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|COMMIT|ROLLBACK|DO|PREPARE|DEALLOCATE|LOAD|REINDEX|CLUSTER|DISCARD|RESET|LISTEN|NOTIFY)\\b";
const SQL_WRITE_FORBIDDEN =
  "\\b(DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|PRAGMA|DO|PREPARE|DEALLOCATE|LOAD|REINDEX|CLUSTER|DISCARD|RESET|LISTEN|NOTIFY)\\b";
const SQL_SINGLE_STATEMENT = ";\\s*\\S";

/** Builds the server-bound `ToolPolicyContract` for a normalized SQL verb mode. */
export function buildPostgresToolPolicy(
  toolName: string = DEFAULT_POSTGRES_TOOL,
  allowSql: PostgresSqlMode
): ToolPolicyContract {
  const predicates: ArgumentPredicate[] = [];
  if (allowSql === "read") {
    predicates.push({
      path: "sql",
      op: "not_regex",
      normalize: "sql",
      value: SQL_READ_FORBIDDEN,
    });
    predicates.push({
      path: "sql",
      op: "not_regex",
      normalize: "sql",
      value: SQL_SINGLE_STATEMENT,
    });
    predicates.push({ path: "sql", op: "regex", normalize: "sql", value: "^(SELECT|WITH)\\b" });
  } else if (allowSql === "write") {
    predicates.push({
      path: "sql",
      op: "not_regex",
      normalize: "sql",
      value: SQL_WRITE_FORBIDDEN,
    });
    predicates.push({
      path: "sql",
      op: "not_regex",
      normalize: "sql",
      value: SQL_SINGLE_STATEMENT,
    });
    predicates.push({
      path: "sql",
      op: "regex",
      normalize: "sql",
      value: "^(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|REPLACE)\\b",
    });
  } else if (allowSql !== "ddl") {
    throw new Error(`Invalid CXP postgres allowSql mode: ${String(allowSql)}`);
  }
  return { tool: toolName, ...(predicates.length > 0 ? { predicates } : {}) };
}

function normalizeSqlParams(params: readonly unknown[] | undefined): unknown[] {
  if (!params) return [];
  return params.map((value) => {
    if (
      value === null ||
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      return value;
    }
    return String(value);
  });
}

/** Builds a deterministic MCP tool-call payload for a SQL query. */
export function buildPostgresPayload(
  call: PostgresQueryCall,
  options: PostgresPayloadOptions = {}
): Record<string, unknown> {
  const args: Record<string, unknown> = {
    sql: call.sql,
    params: normalizeSqlParams(call.params),
    env: options.env ?? "default",
  };
  if (options.database !== undefined) args.database = options.database;
  if (options.maxRows !== undefined) args.row_cap = options.maxRows;
  return buildMcpToolCallPayload(options.toolName ?? DEFAULT_POSTGRES_TOOL, args, {
    rpcId: CXP_POSTGRES_CALL_RPC_ID,
  });
}

/** Evaluates a SQL call through a CXP gate without throwing on DENY. */
export async function evaluatePostgresQuery(
  call: PostgresQueryCall,
  gate: AdapterGateContext,
  options: PostgresPayloadOptions = {},
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  return gate.evaluate(buildPostgresPayload(call, options), incomingMandate);
}

interface PostgresRuntime {
  readonly gate: AdapterGateContext;
  readonly payloadOptions: PostgresPayloadOptions;
  readonly resolveMandate?: PostgresAdapterOptions["resolveMandate"];
  readonly maxRows?: number;
  /** Mutable policy map so per-call contracts can be registered when we own the gate. */
  readonly policies?: Record<string, ToolPolicyContract>;
}

function buildRuntime(
  options: PostgresAdapterOptions,
  existingGate?: AdapterGateContext
): PostgresRuntime {
  const {
    toolName,
    env,
    maxRows,
    database,
    allowSql,
    resolveMandate,
    ...gateOptions
  } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const payloadOptions: PostgresPayloadOptions = {
    ...(toolName !== undefined ? { toolName } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(maxRows !== undefined ? { maxRows } : {}),
    ...(database !== undefined ? { database } : {}),
  };
  const resolvedTool = toolName ?? DEFAULT_POSTGRES_TOOL;
  if (existingGate) {
    if (allowSql !== undefined) {
      const current =
        existingGate.options.toolPolicies !== undefined
          ? existingGate.options.toolPolicies
          : gateOptions.toolPolicies;
      if (current === undefined) {
        throw new Error(
          "Postgres adapter allowSql with existingGate requires existingGate toolPolicies"
        );
      }
      if (lookupToolPolicyContract(current, resolvedTool) === undefined) {
        const merged: Record<string, ToolPolicyContract> = {
          ...current,
          [resolvedTool]: buildPostgresToolPolicy(resolvedTool, allowSql),
        };
        try {
          (
            existingGate.options as { toolPolicies?: Readonly<Record<string, ToolPolicyContract>> }
          ).toolPolicies = merged;
        } catch {
          throw new Error(
            "Postgres adapter allowSql could not merge into existingGate toolPolicies"
          );
        }
      }
    }
    return { gate: existingGate, payloadOptions, resolveMandate, maxRows };
  }
  const policies: Record<string, ToolPolicyContract> = { ...(gateOptions.toolPolicies ?? {}) };
  if (allowSql !== undefined && lookupToolPolicyContract(policies, resolvedTool) === undefined) {
    policies[resolvedTool] = buildPostgresToolPolicy(resolvedTool, allowSql);
  }
  const gate = createAdapterGate({
    ...gateOptions,
    toolPolicies: policies,
  });
  return { gate, payloadOptions, resolveMandate, maxRows, policies };
}

function capRows<TResult>(result: TResult, maxRows: number | undefined): TResult {
  if (maxRows === undefined || result === null || typeof result !== "object") return result;
  const rec = result as Record<string, unknown>;
  const rows = rec.rows;
  if (!Array.isArray(rows) || rows.length <= maxRows) return result;
  return { ...rec, rows: rows.slice(0, maxRows) } as TResult;
}

function guardQueryFn<TResult>(
  runtime: PostgresRuntime,
  queryFn: PostgresQueryFn<TResult>
): PostgresQueryFn<TResult> {
  return async (sql: string, params: readonly unknown[] = []): Promise<TResult> => {
    const call: PostgresQueryCall = { sql, params };
    const payload = buildPostgresPayload(call, runtime.payloadOptions);
    const hasResolver = runtime.resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await runtime.resolveMandate!(call);
      } catch {
        const rejected = await runtime.gate.evaluateRejected(
          payload,
          "mandate_resolve_failed"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const result =
      hasResolver && mandate == null
        ? await runtime.gate.evaluateMissingMandate(payload)
        : await runtime.gate.evaluate(payload, mandate);
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    const out = await queryFn(sql, params);
    return capRows(out, runtime.maxRows);
  };
}

/**
 * Wraps a bare `query(sql, params)` function so every statement is gated
 * before it reaches the driver.
 */
export function wrapPostgresQuery<TResult>(
  queryFn: PostgresQueryFn<TResult>,
  options: PostgresAdapterOptions,
  existingGate?: AdapterGateContext
): PostgresQueryFn<TResult> {
  const runtime = buildRuntime(options, existingGate);
  return guardQueryFn(runtime, queryFn);
}

/**
 * Wraps a `pg`-like client (`query` and, when present, `transaction`) with a
 * Proxy. No driver import is required. Statements run inside a transaction
 * callback are guarded too.
 */
export function wrapPostgresClient<T extends PostgresClientLike>(
  client: T,
  options: PostgresAdapterOptions,
  existingGate?: AdapterGateContext
): T {
  const runtime = buildRuntime(options, existingGate);
  return new Proxy(client, {
    get(target, prop, receiver) {
      if (prop === "query" && typeof target.query === "function") {
        const original = target.query.bind(target);
        return guardQueryFn(runtime, (sql: string, params?: readonly unknown[]) =>
          original(sql, params as readonly string[] | undefined)
        );
      }
      if (prop === "transaction" && typeof target.transaction === "function") {
        const original = target.transaction.bind(target);
        return (fn: (query: PostgresQueryFn) => unknown) =>
          original((query: PostgresQueryFn) => fn(guardQueryFn(runtime, query)));
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}
