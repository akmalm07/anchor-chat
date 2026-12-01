import { spawnSync } from "node:child_process";
import { createPublicClient, http, parseAbi, zeroHash } from "viem";
import { baseSepolia } from "viem/chains";
import { entryPoint06Address } from "viem/account-abstraction";

const registry = process.env.ANCHOR_REGISTRY_ADDRESS;
const rpc = new URL(process.env.ANCHOR_PUBLIC_RPC_URL ?? "https://sepolia.base.org");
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
if (rpc.protocol !== "https:" || rpc.username || rpc.password || rpc.search || rpc.hash) {
  throw new Error("Set ANCHOR_PUBLIC_RPC_URL to a public HTTPS RPC endpoint.");
}
const client = createPublicClient({ chain: baseSepolia, transport: http(rpc.href) });
if (await client.getChainId() !== baseSepolia.id) throw new Error("The RPC is not on Base Sepolia.");
for (const address of [registry, "0xba5ed110efdba3d005bfc882d75358acbbb85842", entryPoint06Address]) {
  const bytecode = await client.getCode({ address });
  if (!bytecode || bytecode === "0x") throw new Error(`Missing contract on Base Sepolia at ${address}.`);
}
await client.readContract({
  address: registry,
  abi: parseAbi([
    "struct Identity { address owner; bytes masterPubKey; uint64 updatedAt; uint32 keyVersion; }",
    "struct DeviceEntry { bytes16 id; bytes32 certificateHash; uint64 expiresAt; }",
    "struct DeviceList { uint64 version; bytes32 commitment; DeviceEntry[] entries; }",
    "function getAccount(bytes32 handleHash) view returns (Identity, DeviceList)",
  ]),
  functionName: "getAccount",
  args: [zeroHash],
});
await client.readContract({
  address: registry, abi: parseAbi([
    "struct Recovery { uint64 revision; bytes publicKey; }",
    "function getRecovery(bytes32 handleHash) view returns (Recovery)",
  ]),
  functionName: "getRecovery", args: [zeroHash],
});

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
  "--keep-vars", "--var", `REGISTRY_ADDRESS:${registry}`, "--var", `REGISTRY_RPC_URL:${rpc.href}`,
], { ...childEnv, CLOUDFLARE_API_TOKEN: token });
