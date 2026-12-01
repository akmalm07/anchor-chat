import { encodeAbiParameters, hexToBytes, keccak256, type Address, type Hex } from "viem";
import { certificateBytes, handleHash, scopeFor } from "./encoding";
import { b64, boundedArray, handle, type Certificate, type PublicConfig } from "./wire";
import { z } from "zod";

const entry = z.strictObject({
  id: z.string().regex(/^0x[0-9a-f]{32}$/),
  certificateHash: z.string().regex(/^0x[0-9a-f]{64}$/),
  expiresAt: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
});
export const deviceListUpdate = z.strictObject({
  handle,
  keyVersion: z.number().int().min(1).max(0xffffffff),
  version: z.string().regex(/^[1-9][0-9]{0,18}$/),
  deadline: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  entries: boundedArray(entry, 8),
  signature: b64(86),
});
export type DeviceListBody = Omit<z.infer<typeof deviceListUpdate>, "signature">;
export const deviceIdBytes = (id: string) => `0x${id.replaceAll("-", "")}` as const;

export function deviceEntry(config: PublicConfig, cert: Certificate) {
  return {
    id: deviceIdBytes(cert.deviceId),
    certificateHash: keccak256(certificateBytes(scopeFor(config), cert)),
    expiresAt: cert.expiresAt,
  };
}

export const onChainEntries = (entries: DeviceListBody["entries"]) => entries.map(entry => ({
  id: entry.id as Hex, certificateHash: entry.certificateHash as Hex, expiresAt: BigInt(entry.expiresAt),
}));

export function isCommittedDevice(config: PublicConfig, entries: Readonly<ReturnType<typeof onChainEntries>>, cert: Certificate, time: number) {
  const expected = deviceEntry(config, cert);
  return expected.expiresAt > time && entries.some(entry => entry.id === expected.id &&
    entry.certificateHash === expected.certificateHash && entry.expiresAt === BigInt(expected.expiresAt));
}

export function deviceListBytes(config: PublicConfig, body: DeviceListBody) {
  return Uint8Array.from(hexToBytes(encodeAbiParameters([
    { type: "string" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" },
    { type: "uint32" }, { type: "uint64" }, { type: "uint64" },
    { type: "tuple[]", components: [
      { name: "id", type: "bytes16" }, { name: "certificateHash", type: "bytes32" }, { name: "expiresAt", type: "uint64" },
    ] },
  ], [
    "anchor-chat/device-list/v1", BigInt(config.chainId), config.registry as Address, handleHash(body.handle),
    body.keyVersion, BigInt(body.version), BigInt(body.deadline), onChainEntries(body.entries),
  ])));
}

export function committedDevices(config: PublicConfig, entries: Readonly<ReturnType<typeof onChainEntries>>, certs: Certificate[], time: number) {
  const byHash = new Map(certs.map(cert => [deviceEntry(config, cert).certificateHash, cert]));
  return entries.filter(entry => entry.expiresAt > BigInt(time)).map(entry => {
    const cert = byHash.get(entry.certificateHash);
    if (!cert || deviceIdBytes(cert.deviceId) !== entry.id || BigInt(cert.expiresAt) !== entry.expiresAt) {
      throw new Error("The relay device list does not match the registry. Sending is paused.");
    }
    return cert;
  });
}
