import { spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createPublicClient, createWalletClient, http } from "viem";
import { foundry } from "viem/chains";
import { foundryBinary } from "./foundry.mjs";

const development = process.argv.includes("--browser-test") ? ".anchor-local/browser-test" : ".anchor-local/dev";
const storage = join(development, "cloudflare");
const state = join(development, "chain.json");
const registryFile = join(development, "registry.json");
const url = "http://localhost:8545";
const port = process.env.ANCHOR_LOCAL_PORT || "8787";
const processes = new Set();

function launch(command, args, options = {}) {
  const child = spawn(command, args, { stdio: "inherit", windowsHide: true, ...options });
  processes.add(child);
  const done = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      processes.delete(child);
      if (code === 0 || signal) resolve();
      else reject(new Error(`${command} exited with code ${code}.`));
    });
  });
  done.catch(() => {});
  return { child, done };
}

function onExit() {
  for (const child of processes) child.kill();
}
process.once("exit", onExit);
process.once("SIGINT", () => process.exit(0));
process.once("SIGTERM", () => process.exit(0));

async function waitForChain(client, child) {
  for (let attempt = 0; attempt < 30; attempt++) {
    if (child.exitCode !== null) throw new Error("Anvil could not start. Check that port 8545 is available.");
    const active = await client.getChainId().catch(() => null);
    if (active === foundry.id) return;
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  throw new Error("Anvil did not start on localhost:8545.");
}

async function deployRegistry(client) {
  const existing = await readFile(registryFile, "utf8").then(JSON.parse).catch(() => null);
  if (existing?.revision === 3 && existing.address && await client.getBytecode({ address: existing.address })) return existing.address;
  const forge = await foundryBinary("forge");
  await launch(forge, ["build", "--root", "contracts"]).done;
  const artifact = JSON.parse(await readFile("contracts/out/IdentityRegistry.sol/IdentityRegistry.json", "utf8"));
  const wallet = createWalletClient({ chain: foundry, transport: http(url) });
  const [account] = await wallet.getAddresses();
  const hash = await wallet.deployContract({ account, abi: artifact.abi, bytecode: artifact.bytecode.object });
  const receipt = await client.waitForTransactionReceipt({ hash });
  if (receipt.status !== "success" || !receipt.contractAddress) throw new Error("Could not deploy the local identity registry.");
  await writeFile(registryFile, JSON.stringify({ revision: 3, address: receipt.contractAddress }));
  return receipt.contractAddress;
}

async function localWorkerConfig(file, address) {
  const config = JSON.parse(await readFile(file, "utf8"));
  config.main = resolve(config.main);
  if (config.assets) config.assets.directory = resolve(config.assets.directory);
  config.vars = { ANCHOR_MODE: "local", REGISTRY_ADDRESS: address, REGISTRY_RPC_URL: url };
  const path = join(development, file);
  await writeFile(path, JSON.stringify(config, null, 2));
  return path;
}

try {
  if (!process.argv.includes("--skip-build")) {
    await launch(process.execPath, ["scripts/build.mjs"]).done;
  }
  await mkdir(development, { recursive: true });
  const client = createPublicClient({ chain: foundry, transport: http(url, { timeout: 600, retryCount: 0 }) });
  if (await client.getChainId().catch(() => null)) throw new Error("Port 8545 is already in use. Stop the existing local chain first.");
  const anvil = launch(await foundryBinary("anvil"), [
    "--host", "127.0.0.1", "--port", "8545", "--chain-id", "31337", "--state", state, "--state-interval", "2", "--quiet",
  ]);
  await Promise.race([waitForChain(client, anvil.child), anvil.done]);
  const address = await deployRegistry(client);
  const [web, relay] = await Promise.all(["wrangler.jsonc", "wrangler.relay.jsonc"].map(file => localWorkerConfig(file, address)));
  const server = launch(process.execPath, [
    "node_modules/wrangler/bin/wrangler.js", "dev", "--config", web, "--config", relay,
    "--ip", "127.0.0.1", "--port", port, "--persist-to", storage,
  ], { env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
  console.log(`Open http://localhost:${port} for the local Anchor Chat preview.`);
  await Promise.race([server.done, anvil.done]);
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
} finally {
  onExit();
}
