import { spawnSync } from "node:child_process";
import { createPublicClient, http } from "viem";
import { baseSepolia } from "viem/chains";
import { entryPoint06Address } from "viem/account-abstraction";
import { independentRpcUrls } from "../src/protocol/rpc-quorum.ts";
import { readAccount, readRecovery } from "../src/protocol/registry.ts";

const registry = process.env.ANCHOR_REGISTRY_ADDRESS;
const [flag, target, ...extra] = process.argv.slice(2);
if (flag !== "--target" || !["relay", "frontend"].includes(target) || extra.length) {
  throw new Error("Specify --target relay or --target frontend.");
}
const tokenName = target === "relay" ? "CLOUDFLARE_RELAY_API_TOKEN" : "CLOUDFLARE_FRONTEND_API_TOKEN";
const token = process.env[tokenName];
if (!token || !process.env.CLOUDFLARE_ACCOUNT_ID) {
  throw new Error(`Set ${tokenName} and CLOUDFLARE_ACCOUNT_ID through the selected release environment.`);
}
if (!registry || !/^0x[0-9a-f]{40}$/i.test(registry) || /^0x0{40}$/i.test(registry)) {
  throw new Error("Set ANCHOR_REGISTRY_ADDRESS to the deployed Base Sepolia IdentityRegistry address.");
}
const rpcUrls = independentRpcUrls(JSON.parse(process.env.ANCHOR_REGISTRY_RPC_URLS ?? "[]"));
const config = { mode: "sepolia", chainId: baseSepolia.id, registry, rpcUrl: rpcUrls[0], rpcUrls };
const client = createPublicClient({ chain: baseSepolia, transport: http(config.rpcUrl) });
if (await client.getChainId() !== baseSepolia.id) throw new Error("The RPC is not on Base Sepolia.");
for (const address of [registry, "0xba5ed110efdba3d005bfc882d75358acbbb85842", entryPoint06Address]) {
  const bytecode = await client.getCode({ address });
  if (!bytecode || bytecode === "0x") throw new Error(`Missing contract on Base Sepolia at ${address}.`);
}
await Promise.all([readAccount(config, "deployment-probe"), readRecovery(config, "deployment-probe")]);

const childEnv = { ...process.env, WRANGLER_SEND_METRICS: "false" };
delete childEnv.CLOUDFLARE_RELAY_API_TOKEN;
delete childEnv.CLOUDFLARE_FRONTEND_API_TOKEN;
delete childEnv.CLOUDFLARE_API_TOKEN;

function run(args, env = childEnv) {
  const result = spawnSync(process.execPath, args, {
    stdio: "inherit", windowsHide: true, env,
  });
  if (result.error || result.status !== 0) process.exit(result.status || 1);
}

if (target === "frontend") run(["scripts/build.mjs"]);
run([
  "node_modules/wrangler/bin/wrangler.js", "deploy", "--config", target === "relay" ? "wrangler.relay.jsonc" : "wrangler.jsonc",
  "--keep-vars", "--var", `REGISTRY_ADDRESS:${registry}`, "--var", `REGISTRY_RPC_URLS:${JSON.stringify(rpcUrls)}`,
], { ...childEnv, CLOUDFLARE_API_TOKEN: token });
