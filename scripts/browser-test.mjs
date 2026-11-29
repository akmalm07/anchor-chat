import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer, connect } from "node:net";

const port = Number(process.env.ANCHOR_LOCAL_PORT || 8787);
const origin = `http://localhost:${port}`;
const config = await fetch(`${origin}/api/config`, { signal: AbortSignal.timeout(3_000) })
  .then(response => response.ok ? response.json() : null)
  .catch(() => null);
if (config?.mode !== "local") throw new Error("Start `npm run dev -- --browser-test` before running the browser smoke test.");

// WebAuthn RP IDs exclude ports, while IndexedDB origins include them.
// Both origins reach the same local Worker, with independent browser key stores.
const connections = new Set();
const proxy = createServer(client => {
  connections.add(client);
  const upstream = connect(port, "127.0.0.1");
  client.on("close", () => { connections.delete(client); upstream.destroy(); });
  client.on("error", () => upstream.destroy());
  upstream.on("error", () => client.destroy());
  client.pipe(upstream).pipe(client);
});
proxy.listen(port + 1, "127.0.0.1");
await once(proxy, "listening");

const name = `anchor-smoke-${process.pid}`;
function cli(...args) {
  const processOptions = { stdio: "inherit", windowsHide: true };
  const child = spawn(process.execPath, ["node_modules/@playwright/cli/playwright-cli.js", `-s=${name}`, ...args], processOptions);
  return once(child, "exit").then(([code]) => {
    if (code !== 0) throw new Error(`Playwright ${args[0]} exited with code ${code}.`);
  });
}

try {
  await cli("open", origin, "--browser", process.env.ANCHOR_TEST_BROWSER || "chrome", "--raw");
  await cli("run-code", "--filename", "scripts/browser-flow.js", "--raw");
} finally {
  try { await cli("close", "--raw"); } catch { /* The browser may have failed to open. */ }
  for (const socket of connections) socket.destroy();
  proxy.close();
}
