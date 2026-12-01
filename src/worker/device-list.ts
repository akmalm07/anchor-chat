import { bytesToHex, createWalletClient, http, type Address } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { deviceListBytes, deviceListUpdate, onChainEntries } from "../protocol/device-list";
import { importMaster, verify } from "../protocol/crypto";
import { handleHash, unbase64 } from "../protocol/encoding";
import { chainFor, readAccount, registryAbi, registryClient } from "../protocol/registry";
import { now, type PublicConfig } from "../protocol/wire";
import { HttpError, json, parseBody, readJson, type Env } from "./environment";

export async function postDeviceList(request: Request, env: Env, config: PublicConfig) {
  const update = parseBody(deviceListUpdate.safeParse(await readJson(request)));
  const snapshot = await readAccount(config, update.handle);
  if (!snapshot || snapshot.keyVersion !== update.keyVersion || update.deadline <= now() || update.deadline > now() + 300 ||
    !await verify(await importMaster(snapshot.masterPubKey), update.signature, deviceListBytes(config, update))) {
    throw new HttpError(403, "The device list signature or deadline is invalid.");
  }
  const signature = unbase64(update.signature);
  const version = BigInt(update.version);
  if (snapshot.list.version + 1n !== version) throw new HttpError(409, "The device list changed. Try again.");
  if (!(await env.API_LIMIT.limit({ key: `device-list:${update.handle}` })).success) {
    throw new HttpError(429, "Too many device updates.");
  }
  const { wallet, account, client } = await registryRelayer(config, env);
  const { request: checked } = await client.simulateContract({
    account, address: config.registry as Address, abi: registryAbi, functionName: "commitDevices",
    args: [handleHash(update.handle), update.keyVersion, version, BigInt(update.deadline), onChainEntries(update.entries),
      bytesToHex(signature.subarray(0, 32)), bytesToHex(signature.subarray(32))],
  });
  const hash = await wallet.writeContract(checked);
  const receipt = await client.waitForTransactionReceipt({ hash, timeout: 12_000 });
  if (receipt.status !== "success") throw new HttpError(409, "The registry did not commit the device list.");
  return json({ ok: true });
}

export async function registryRelayer(config: PublicConfig, env: Env) {
  const wallet = createWalletClient({ chain: chainFor(config), transport: http(config.rpcUrl) });
  const [local] = config.mode === "local" ? await wallet.getAddresses() : [];
  const key = env.DEVICE_LIST_RELAYER_KEY;
  const account = local ?? (config.mode === "sepolia" && key && /^0x[0-9a-f]{64}$/i.test(key)
    ? privateKeyToAccount(key as `0x${string}`) : undefined);
  if (!account) throw new HttpError(503, "The registry transaction relayer is unavailable.");
  return { wallet, account, client: registryClient(config) };
}
