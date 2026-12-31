/** Run the CXP interactive three-act security gate demo from a local clone. */
async function loadRunDemoCommand() {
  try {
    const cli = await import("@cxp-js/cli");
    if (typeof cli.runDemoCommand === "function") return cli.runDemoCommand;
  } catch {
    // fall back to the repository sources below
  }
  const cli = await import("../../packages/cli/src/index.ts");
  return cli.runDemoCommand;
}

const runDemoCommand = await loadRunDemoCommand();
const argv = process.argv.slice(2);
const pqIndex = argv.indexOf("--pq");
await runDemoCommand({
  fast: argv.includes("--fast"),
  json: argv.includes("--json"),
  ...(argv.includes("--no-color") ? { color: false } : {}),
  ...(pqIndex >= 0 && argv[pqIndex + 1] ? { pq: argv[pqIndex + 1] } : {}),
});
