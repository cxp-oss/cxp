#!/usr/bin/env node
/**
 * Emit publishable ESM (+ best-effort .d.ts) for every @cxp-js package.
 *
 * Two deliberate choices:
 *
 * 1. JavaScript is emitted with Node's own `module.stripTypeScriptTypes` — the
 *    exact transform Node applies when it runs the `.ts` sources, so the
 *    published bytes behave identically to the bytes the test suite exercises.
 *    No compiler sits between the tested code and the shipped code.
 *
 * 2. Declarations are emitted by `tsc --emitDeclarationOnly --noCheck`, because
 *    TypeScript is the only thing that can produce `.d.ts`. `--noCheck` is what
 *    keeps this a packaging step rather than a retroactive type-safety gate: a
 *    strict-mode complaint in a proxy handler must not block a publish, and
 *    fixing those belongs in its own change. `tsc` is a devDependency and never
 *    reaches a consumer.
 *
 * Why a mirror at all: monorepo sources import siblings through relative paths
 * (`../../sign/src/index.ts`). A published package cannot — the path escapes the
 * package directory. The mirror rewrites only those specifiers to
 * `@cxp-js/<pkg>`; sources in the repo, and every test that reads them, are
 * untouched.
 */
import { execFileSync } from "node:child_process";
import { stripTypeScriptTypes } from "node:module";
import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync, symlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TSC = join(ROOT, "node_modules", ".bin", "tsc");

// Dependency order: each package is built after the siblings it imports.
const PACKAGES = ["canonicalize", "sign", "merkle", "gate", "gate-store", "verify", "adapters", "cli"];

const CROSS_PACKAGE = /(["'])\.\.\/\.\.\/([a-z-]+)\/src\/index\.ts\1/g;

function rewrite(contents) {
  return contents.replace(CROSS_PACKAGE, (_m, _q, pkg) => `"@cxp-js/${pkg}"`);
}

function emitJs(pkg) {
  const dist = join(ROOT, "packages", pkg, "dist");
  for (const dir of ["src", "bin"]) {
    const from = join(ROOT, "packages", pkg, dir);
    let entries;
    try {
      entries = readdirSync(from);
    } catch {
      continue; // package has no bin/ directory
    }
    for (const entry of entries.filter((e) => e.endsWith(".ts"))) {
      const out = join(dist, dir, entry.replace(/\.ts$/, ".js"));
      mkdirSync(dirname(out), { recursive: true });
      // stop 1: cross-package specifiers become bare package specifiers.
      const rewritten = rewrite(readFileSync(join(from, entry), "utf8"));
      // stop 2: type stripping, then relative `./x.ts` / `../x.ts` -> `.js`.
      const js = stripTypeScriptTypes(rewritten).replace(
        /(["'])(\.{1,2}\/[^"']+)\.ts\1/g,
        (_m, q, spec) => `${q}${spec}.js${q}`
      );
      writeFileSync(out, js);
      if (dir === "bin") chmodSync(out, 0o755);
    }
    if (dir === "bin") {
      for (const entry of entries.filter((e) => e.endsWith(".js"))) {
        const out = join(dist, dir, entry);
        mkdirSync(dirname(out), { recursive: true });
        writeFileSync(out, readFileSync(join(from, entry)));
        chmodSync(out, 0o755);
      }
    }
  }
}

/** Mirror sources so declarations can resolve siblings as packages, not as files. */
function prepareTypes(pkg) {
  const build = join(ROOT, ".build", pkg);
  rmSync(build, { recursive: true, force: true });
  for (const dir of ["src", "bin"]) {
    const from = join(ROOT, "packages", pkg, dir);
    let entries;
    try {
      entries = readdirSync(from);
    } catch {
      continue;
    }
    for (const entry of entries.filter((e) => e.endsWith(".ts"))) {
      const target = join(build, dir, entry);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, rewrite(readFileSync(join(from, entry), "utf8")));
    }
  }
  writeFileSync(join(build, "package.json"), JSON.stringify({ type: "module" }, null, 2) + "\n");

  const linkRoot = join(ROOT, ".build", "node_modules", "@cxp-js");
  mkdirSync(linkRoot, { recursive: true });
  for (const dep of PACKAGES) {
    if (dep === pkg) continue;
    const link = join(linkRoot, dep);
    rmSync(link, { recursive: true, force: true });
    symlinkSync(join(ROOT, "packages", dep), link, "dir");
  }

  writeFileSync(
    join(build, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          target: "ES2022",
          lib: ["ES2022"],
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          declaration: true,
          emitDeclarationOnly: true,
          noCheck: true,
          skipLibCheck: true,
          allowImportingTsExtensions: true,
          rewriteRelativeImportExtensions: true,
          types: ["node"],
          rootDir: build,
          outDir: join(ROOT, "packages", pkg, "dist"),
        },
        include: [join(build, "src/**/*.ts"), join(build, "bin/**/*.ts")],
      },
      null,
      2
    ) + "\n"
  );
  return build;
}

for (const pkg of PACKAGES) {
  process.stdout.write(`  @cxp-js/${pkg}\n`);
  rmSync(join(ROOT, "packages", pkg, "dist"), { recursive: true, force: true });
  emitJs(pkg);
  const build = prepareTypes(pkg);
  execFileSync(TSC, ["-p", join(build, "tsconfig.json")], { stdio: "inherit", cwd: ROOT });
}

rmSync(join(ROOT, ".build"), { recursive: true, force: true });
console.log("built:", PACKAGES.length, "packages");
