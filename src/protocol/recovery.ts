import { encodeAbiParameters, hexToBytes, type Address, type Hex } from "viem";
import { z } from "zod";
import { handleHash } from "./encoding";
import { masterKeyFormat } from "./registry";
import { b64, handle, type PublicConfig } from "./wire";

export const recoveryUpdate = z.strictObject({
  action: z.enum(["set-recovery", "rotate-with-recovery"]),
  handle,
  keyVersion: z.number().int().min(1).max(0xffffffff),
  revision: z.string().regex(/^[1-9][0-9]{0,18}$/),
  deadline: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  key: z.string().regex(masterKeyFormat),
  signature: b64(86),
});
export type RecoveryUpdate = Omit<z.infer<typeof recoveryUpdate>, "signature">;

export function recoveryBytes(config: PublicConfig, update: RecoveryUpdate) {
  return Uint8Array.from(hexToBytes(encodeAbiParameters([
    { type: "string" }, { type: "string" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" },
    { type: "uint32" }, { type: "uint64" }, { type: "uint64" }, { type: "bytes" },
  ], [
    "anchor-chat/recovery/v1", update.action, BigInt(config.chainId), config.registry as Address,
    handleHash(update.handle), update.keyVersion, BigInt(update.revision), BigInt(update.deadline), update.key as Hex,
  ])));
}
