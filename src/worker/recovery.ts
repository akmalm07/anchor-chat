import { bytesToHex, type Address, type Hex } from "viem";
import { importMaster, verify } from "../protocol/crypto";
import { handleHash, unbase64 } from "../protocol/encoding";
import { recoveryBytes, recoveryUpdate } from "../protocol/recovery";
import { readIdentity, readRecovery, registryAbi } from "../protocol/registry";
import { type PublicConfig, now } from "../protocol/wire";
import { registryRelayer } from "./device-list";
import { type Env, HttpError, json, parseBody, readJson } from "./environment";

export async function postRecovery(request: Request, env: Env, config: PublicConfig) {
  const update = parseBody(recoveryUpdate.safeParse(await readJson(request)));
  if (update.deadline < now() || update.deadline > now() + 300) throw new HttpError(403, "The recovery update expired.");
  const [identity, backup] = await Promise.all([readIdentity(config, update.handle), readRecovery(config, update.handle)]);
  const enroll = update.action === "set-recovery";
  const revision = BigInt(update.revision);
  const signer = enroll ? identity?.masterPubKey : backup.publicKey;
  if (!identity || identity.keyVersion !== update.keyVersion ||
    (enroll ? backup.publicKey !== "0x" || backup.revision + 1n !== revision : backup.revision !== revision) ||
    !signer || signer === "0x" ||
    !await verify(await importMaster(signer), update.signature, recoveryBytes(config, update))) {
    throw new HttpError(403, "This recovery update is unauthorized or stale.");
  }
  if (!(await env.SIGNUP_LIMIT.limit({ key: `recovery:${update.handle}` })).success) {
    throw new HttpError(429, "Too many recovery requests.");
  }
  const signature = unbase64(update.signature);
  const { wallet, account, client } = await registryRelayer(config, env);
  const { request: checked } = await client.simulateContract({
    account, address: config.registry as Address, abi: registryAbi, functionName: enroll ? "setRecoveryKey" : "rotateWithRecovery",
    args: [handleHash(update.handle), update.keyVersion, revision, BigInt(update.deadline), update.key as Hex,
      bytesToHex(signature.subarray(0, 32)), bytesToHex(signature.subarray(32))],
  });
  const hash = await wallet.writeContract(checked);
  const receipt = await client.waitForTransactionReceipt({ hash, timeout: 12_000 });
  if (receipt.status !== "success") throw new HttpError(409, "The registry did not confirm the recovery update.");
  return json({ ok: true });
}
