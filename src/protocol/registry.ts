import {
  createPublicClient, decodeFunctionResult, encodeFunctionData, http, parseAbi, zeroAddress, type Address, type Hex,
} from "viem";
import { baseSepolia, foundry } from "viem/chains";
import { handleHash } from "./encoding";
import type { PublicConfig } from "./wire";
import { independentRpcUrls, readQuorum } from "./rpc-quorum";

export const registryAbi = parseAbi([
  "struct Identity { address owner; bytes masterPubKey; uint64 updatedAt; uint32 keyVersion; }",
  "struct DeviceEntry { bytes16 id; bytes32 certificateHash; uint64 expiresAt; }",
  "struct DeviceList { uint64 version; bytes32 commitment; DeviceEntry[] entries; }",
  "function getIdentity(bytes32 handleHash) view returns (Identity)",
  "function registerMasterKey(bytes32 handleHash, bytes masterPubKey)",
  "function getAccount(bytes32 handleHash) view returns (Identity, DeviceList)",
  "function commitDevices(bytes32 handleHash, uint32 keyVersion, uint64 version, uint64 deadline, DeviceEntry[] entries, bytes32 r, bytes32 s)",
  "struct Recovery { uint64 revision; bytes publicKey; }",
  "function getRecovery(bytes32 handleHash) view returns (Recovery)",
  "function setRecoveryKey(bytes32 handleHash, uint32 keyVersion, uint64 revision, uint64 deadline, bytes newKey, bytes32 r, bytes32 s)",
  "function rotateWithRecovery(bytes32 handleHash, uint32 keyVersion, uint64 revision, uint64 deadline, bytes newMasterPubKey, bytes32 r, bytes32 s)",
]);

export const masterKeyFormat = /^0x04[0-9a-f]{128}$/i;
export const chainFor = (config: PublicConfig) => config.mode === "local" ? foundry : baseSepolia;

export function registryClient(config: PublicConfig) {
  return createPublicClient({ chain: chainFor(config), transport: http(config.rpcUrl, { timeout: 8_000, retryCount: 1 }) });
}

async function registryRead(config: PublicConfig, user: string, name: "getIdentity" | "getAccount" | "getRecovery") {
  const args = [handleHash(user)] as const;
  const address = config.registry as Address;
  const data = encodeFunctionData({ abi: registryAbi, functionName: name, args });
  let response: Hex;
  if (config.mode === "local") {
    const result = await registryClient(config).call({ to: address, data });
    if (!result.data) throw new Error("The development registry is unavailable.");
    response = result.data;
  } else {
    const endpoints = independentRpcUrls(config.rpcUrls ?? []);
    response = await readQuorum(endpoints.map(endpoint => {
      const transport = http(endpoint, {
        timeout: 5_000, retryCount: 0, maxResponseBodySize: 65_536,
        fetchOptions: { redirect: "error", cache: "no-store" },
      })({ chain: baseSepolia });
      return (method, params) => transport.request({ method, params });
    }), config.chainId, address, data);
  }
  return response;
}

export async function readIdentity(config: PublicConfig, user: string) {
  const data = await registryRead(config, user, "getIdentity");
  const identity = decodeFunctionResult({ abi: registryAbi, functionName: "getIdentity", data });
  return checkedIdentity(identity);
}

function checkedIdentity(identity: { owner: Address; masterPubKey: Hex; keyVersion: number }) {
  if (identity.owner === zeroAddress) return null;
  if (!masterKeyFormat.test(identity.masterPubKey) || identity.keyVersion < 1) {
    throw new Error("Identity has an invalid master public key.");
  }
  return { owner: identity.owner, masterPubKey: identity.masterPubKey.toLowerCase() as Hex, keyVersion: identity.keyVersion };
}

export async function readAccount(config: PublicConfig, user: string) {
  const data = await registryRead(config, user, "getAccount");
  const [identity, list] = decodeFunctionResult({ abi: registryAbi, functionName: "getAccount", data });
  const checked = checkedIdentity(identity);
  return checked && { ...checked, list };
}

export async function readRecovery(config: PublicConfig, user: string) {
  const data = await registryRead(config, user, "getRecovery");
  return decodeFunctionResult({ abi: registryAbi, functionName: "getRecovery", data });
}
