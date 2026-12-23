#!/usr/bin/env node
import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const candidates = [
  join(here, "..", "src", "index.js"),
  join(here, "..", "src", "index.ts"),
];
const entry = candidates.find((path) => existsSync(path));
if (!entry) {
  process.stderr.write("[cxp-wrap] could not locate the CLI entrypoint\n");
  process.exit(1);
}
const mod = await import(pathToFileURL(entry).href);
const code = await mod.main(process.argv.slice(2));
process.exitCode = code;
