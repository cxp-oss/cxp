import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createPostgresStores, createRedisStores } from "../../gate-store/src/index.ts";
import { createFrameSigner, type WrapSignerOptions } from "./wrap.ts";

export interface WrapCliOptions extends WrapSignerOptions {
  readonly store?: string;
  readonly command: string;
  readonly args: readonly string[];
}

export async function resolveWrapStore(store: string | undefined): Promise<void> {
  const dsn = store ?? "memory";
  if (dsn === "memory") return;
  if (dsn.startsWith("redis://") || dsn.startsWith("rediss://")) {
    const stores = createRedisStores({ url: dsn });
    try {
      await stores.client.connect();
      const pong = await stores.client.command(["PING"]);
      if (pong !== "PONG") throw new Error(`unexpected PING reply: ${String(pong)}`);
    } catch (err) {
      await stores.close().catch(() => {});
      throw new Error(
        `CXP wrap store unreachable (redis): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    await stores.close().catch(() => {});
    return;
  }
  if (dsn.startsWith("postgres://") || dsn.startsWith("postgresql://")) {
    const stores = createPostgresStores({ connectionString: dsn });
    try {
      await stores.client.query("SELECT 1");
    } catch (err) {
      await stores.close().catch(() => {});
      throw new Error(
        `CXP wrap store unreachable (postgres): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    await stores.close().catch(() => {});
    return;
  }
  throw new Error(
    `Unsupported CXP wrap store DSN: ${dsn} (expected "memory", redis://, postgres://, or postgresql://)`
  );
}

export interface WrappedStdioProcess {
  readonly child: ReturnType<typeof spawn>;
  readonly done: Promise<number>;
}

export async function createWrappedStdioProcess(
  options: WrapCliOptions
): Promise<WrappedStdioProcess> {
  await resolveWrapStore(options.store);
  const signer = await createFrameSigner({
    pq: options.pq,
    key: options.key,
    ttlSeconds: options.ttlSeconds,
  });
  const child = spawn(options.command, [...options.args], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  if (!child.stdin || !child.stdout) {
    throw new Error("Failed to attach stdio pipes to wrapped MCP server");
  }
  child.stdout.on("data", (chunk: Buffer | string) => {
    process.stdout.write(chunk);
  });
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line: string) => {
    let out: string;
    try {
      const signed = signer.signLine(line);
      out = signed !== undefined ? signed : line;
    } catch (err) {
      process.stderr.write(
        `[cxp-wrap] failed to sign frame: ${err instanceof Error ? err.message : String(err)}\n`
      );
      return;
    }
    child.stdin!.write(`${out}\n`);
  });
  process.stdin.on("end", () => {
    child.stdin?.end();
  });
  child.on("error", (err) => {
    process.stderr.write(`[cxp-wrap] child error: ${err.message}\n`);
  });
  const done = new Promise<number>((resolve) => {
    child.on("exit", (code) => resolve(code ?? 0));
  });
  return { child, done };
}
