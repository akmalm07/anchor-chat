import { z } from "zod";
import { createBundlerClient, toCoinbaseSmartAccount, toWebAuthnAccount } from "viem/account-abstraction";
import { encodeFunctionData, http, type Address, type Hex } from "viem";
import { importMaster, sign, verifyCertificate, verifyRevocation, type Device } from "@/protocol/crypto";
import { handleHash, prekeyClaimBytes, scopeFor } from "@/protocol/encoding";
import { readAccount, readIdentity, registryAbi, registryClient } from "@/protocol/registry";
import { committedDevices, deviceEntry, isCommittedDevice, type DeviceListBody } from "@/protocol/device-list";
import { b64, CERT_TTL, directory, now, publicConfig, type Certificate, type PublicConfig, type Revocation } from "@/protocol/wire";
import { recordDeviceTrust } from "./storage";
import type { RecoveryUpdate } from "@/protocol/recovery";
import { independentRpcUrls } from "@/protocol/rpc-quorum";
import { parseJsonStream } from "@/protocol/json";

type Account = NonNullable<Awaited<ReturnType<typeof readAccount>>>;

function observeAccount(config: PublicConfig, user: string, account: Account, time: number, revocations: Revocation[] = []) {
  return recordDeviceTrust(`${scopeFor(config)}:${user}`, {
    keyVersion: account.keyVersion, version: account.list.version, commitment: account.list.commitment,
    revoked: revocations.map(command => ({ id: command.deviceId, expires: command.issuedAt + CERT_TTL + 60 })),
  }, time);
}

export async function verifyCommittedCertificate(config: PublicConfig, cert: Certificate, account: Account | null, time = now()) {
  if (!account) return false;
  const revoked = await observeAccount(config, cert.handle, account, time);
  return !revoked.has(cert.deviceId) && isCommittedDevice(config, account.list.entries, cert, time) &&
    await verifyCertificate(scopeFor(config), cert, await importMaster(account.masterPubKey), cert.handle, account.keyVersion);
}

async function request(path: string, body?: unknown, limit = 16_384): Promise<unknown> {
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    ...(body === undefined ? {} : { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.body) throw new Error("The service returned an empty response.");
  const data = await parseJsonStream(response.body, limit);
  if (!response.ok) {
    const error = z.object({ error: z.string().max(200) }).safeParse(data);
    throw new Error(error.success ? error.data.error : "The service did not complete the request.");
  }
  return data;
}

export async function getConfig() {
  const config = publicConfig.parse(await request("/api/config"));
  const url = new URL(config.rpcUrl);
  const local = config.mode === "local" && config.chainId === 31337 && location.hostname === "localhost" &&
    url.href === "http://localhost:8545/";
  if (local) {
    if (await registryClient(config).getChainId() !== config.chainId) throw new Error("The identity registry RPC returned the wrong network.");
  } else if (config.mode !== "sepolia" || config.chainId !== 84532 ||
      independentRpcUrls(config.rpcUrls ?? [])[0] !== url.href) {
    throw new Error("The app is configured for an unsupported network.");
  }
  return config;
}

export function publishDevice(cert: Certificate) {
  return request(`/api/users/${cert.handle}/devices`, cert);
}

export function publishRevocation(command: Revocation) {
  return request(`/api/users/${command.handle}/revoke`, command);
}

export function submitDeviceList(body: DeviceListBody, signature: string) {
  return request("/api/device-list", { ...body, signature });
}

export function submitRecovery(body: RecoveryUpdate, signature: string) {
  return request("/api/recovery", { ...body, signature });
}

export async function claimPrekey(config: PublicConfig, sender: Device, target: Certificate) {
  const targetCertificateHash = deviceEntry(config, target).certificateHash;
  const signature = await sign(sender.signing, prekeyClaimBytes(
    scopeFor(config), deviceEntry(config, sender.cert).certificateHash, targetCertificateHash,
  ));
  const result = z.object({ key: b64(43) }).parse(await request(`/api/users/${target.handle}/prekey`, {
    sender: sender.cert, targetDeviceId: target.deviceId, targetCertificateHash, signature,
  }));
  if (!target.prekeys.includes(result.key)) throw new Error("The relay prekey does not match the device certificate.");
  return result.key;
}
export async function verifiedDirectory(config: PublicConfig, user: string) {
  const [identity, result] = await Promise.all([
    readAccount(config, user), request(`/api/users/${user}/devices`, undefined, 1_250_000),
  ]);
  if (!identity) return null;
  const response = directory.parse(result);
  const scope = scopeFor(config);
  const master = await importMaster(identity.masterPubKey);
  const revocations = (await Promise.all(response.revocations.map(async command =>
    await verifyRevocation(scope, command, master, user, identity.keyVersion) ? command : null,
  ))).filter(command => command !== null);
  const time = now();
  const revoked = await observeAccount(config, user, identity, time, revocations);
  const verified = (await Promise.all(response.devices.map(async cert =>
    await verifyCertificate(scope, cert, master, user, identity.keyVersion) ? cert : null,
  ))).filter(cert => cert !== null);
  const devices = committedDevices(config, identity.list.entries, verified, time).filter(cert => !revoked.has(cert.deviceId));
  return { identity, master, devices, revoked };
}

const gasPriceResponse = z.object({
  result: z.object({
    fast: z.object({ maxFeePerGas: z.string().regex(/^0x[0-9a-f]+$/i), maxPriorityFeePerGas: z.string().regex(/^0x[0-9a-f]+$/i) }),
  }),
});

export async function registerIdentity(
  config: PublicConfig, cert: Certificate, masterPubKey: Hex, owner: { id: string; publicKey: Hex },
) {
  let expectedOwner: string;
  if (config.mode === "local") {
    const result = z.object({ owner: z.string().regex(/^0x[0-9a-f]{40}$/i) })
      .parse(await request("/api/local/register", { cert, masterPubKey }));
    expectedOwner = result.owner;
  } else {
    const client = registryClient(config);
    const passkey = toWebAuthnAccount({ credential: owner, rpId: location.hostname });
    const account = await toCoinbaseSmartAccount({ client, owners: [passkey], version: "1.1" });
    expectedOwner = account.address;
    const bundler = createBundlerClient({
      client, account, transport: http(`${location.origin}/api/sponsor`, { timeout: 20_000, retryCount: 0 }),
      paymaster: true,
      userOperation: {
        async estimateFeesPerGas() {
          const data = await request("/api/sponsor", {
            jsonrpc: "2.0", id: 1, method: "pimlico_getUserOperationGasPrice", params: [],
          });
          const { fast } = gasPriceResponse.parse(data).result;
          return { maxFeePerGas: BigInt(fast.maxFeePerGas), maxPriorityFeePerGas: BigInt(fast.maxPriorityFeePerGas) };
        },
      },
    });
    const hash = await bundler.sendUserOperation({
      nonce: 0n,
      calls: [{
        to: config.registry as Address,
        data: encodeFunctionData({ abi: registryAbi, functionName: "registerMasterKey", args: [handleHash(cert.handle), masterPubKey] }),
      }],
    });
    const receipt = await bundler.waitForUserOperationReceipt({ hash, timeout: 60_000 });
    if (!receipt.success) throw new Error("The sponsored transaction did not register this handle.");
  }
  const identity = await readIdentity(config, cert.handle);
  if (identity?.masterPubKey !== masterPubKey || identity.owner.toLowerCase() !== expectedOwner.toLowerCase()) {
    throw new Error("The on-chain identity does not match this registration.");
  }
}
