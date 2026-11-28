import {
  createPublicClient, http, parseAbi, zeroAddress, type Address, type Hex,
} from "viem";
import { baseSepolia, foundry } from "viem/chains";
import { handleHash } from "./encoding";
import type { PublicConfig } from "./wire";

export const registryAbi = parseAbi([
  "struct Identity { address owner; bytes masterPubKey; uint64 updatedAt; uint32 keyVersion; }",
  "function getIdentity(bytes32 handleHash) view returns (Identity)",
  "function registerMasterKey(bytes32 handleHash, bytes masterPubKey)",
  "function rotateMasterKey(bytes32 handleHash, bytes newMasterPubKey)",
]);

export const masterKeyFormat = /^0x04[0-9a-f]{128}$/i;
export const chainFor = (config: PublicConfig) => config.mode === "local" ? foundry : baseSepolia;

export function registryClient(config: PublicConfig) {
  return createPublicClient({ chain: chainFor(config), transport: http(config.rpcUrl, { timeout: 8_000, retryCount: 1 }) });
}

export async function readIdentity(config: PublicConfig, user: string) {
  const identity = await registryClient(config).readContract({
    address: config.registry as Address, abi: registryAbi, functionName: "getIdentity", args: [handleHash(user)],
  });
  if (identity.owner === zeroAddress) return null;
  if (!masterKeyFormat.test(identity.masterPubKey) || identity.keyVersion < 1) {
    throw new Error("Identity has an invalid master public key.");
  }
  return { owner: identity.owner, masterPubKey: identity.masterPubKey.toLowerCase() as Hex, keyVersion: identity.keyVersion };
}
