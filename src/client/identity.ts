import { p256 } from "@noble/curves/nist.js";
import { issueDevice, sign, signRevocation, type Device, type MasterIdentity } from "@/protocol/crypto";
import { base64, scopeFor, unbase64 } from "@/protocol/encoding";
import { readAccount, readIdentity, readRecovery } from "@/protocol/registry";
import { recoveryBytes, type RecoveryUpdate } from "@/protocol/recovery";
import { deviceEntry, deviceIdBytes, deviceListBytes, type DeviceListBody } from "@/protocol/device-list";
import { now, type Certificate, type PublicConfig } from "@/protocol/wire";
import { publishDevice, publishRevocation, registerIdentity, submitDeviceList, submitRecovery, verifiedDirectory } from "./api";
import { createPasskey, deriveMaster, readPasskeySeed } from "./passkeys";
import { activateDevice } from "./storage";
import { enrollOlm } from "./olm";

async function signRegistry(master: MasterIdentity, bytes: Uint8Array<ArrayBuffer>) {
  for (let attempt = 0; attempt < 32; attempt++) {
    const signature = await sign(master.privateKey, bytes);
    if (!p256.Signature.fromBytes(unbase64(signature)).hasHighS()) return signature;
  }
  throw new Error("The registry update could not be signed.");
}

async function updateDeviceList(config: PublicConfig, user: string, master: MasterIdentity, add?: Certificate, remove?: string) {
  const account = await readAccount(config, user);
  if (!account || account.masterPubKey !== master.publicKey ||
    (add && account.keyVersion !== add.keyVersion)) throw new Error("The master identity changed.");
  const time = now();
  const entries = account.list.entries.filter(entry => entry.expiresAt > BigInt(time) &&
    (!remove || entry.id !== deviceIdBytes(remove))).map(entry => ({ ...entry, expiresAt: Number(entry.expiresAt) }));
  if (add) entries.push(deviceEntry(config, add));
  if (entries.length > 8) throw new Error("Remove a linked device before adding another.");
  entries.sort((a, b) => a.id.localeCompare(b.id));
  const body: DeviceListBody = {
    handle: user, keyVersion: account.keyVersion, version: (account.list.version + 1n).toString(), deadline: time + 180, entries,
  };
  const bytes = deviceListBytes(config, body);
  await submitDeviceList(body, await signRegistry(master, bytes));
  const confirmed = await readAccount(config, user);
  const expected = add && deviceEntry(config, add);
  if (!confirmed || confirmed.masterPubKey !== master.publicKey || confirmed.list.version < BigInt(body.version) ||
    (expected && !confirmed.list.entries.some(entry => entry.certificateHash === expected.certificateHash)) ||
    (remove && confirmed.list.entries.some(entry => entry.id === deviceIdBytes(remove)))) {
    throw new Error("The device update could not be confirmed on the registry.");
  }
}

export async function signUp(config: PublicConfig, user: string, onRegistration: () => void): Promise<Device> {
  if (await readIdentity(config, user)) throw new Error("That handle is already registered. Sign in or choose another handle.");
  const { seed, owner } = await createPasskey(user);
  const scope = scopeFor(config);
  const master = await deriveMaster(seed, scope);
  const olm = await enrollOlm();
  const device = await issueDevice(scope, user, 1, master, olm);
  onRegistration();
  await registerIdentity(config, device.cert, master.publicKey, owner);
  await publishDevice(device.cert);
  await updateDeviceList(config, user, master, device.cert);
  await activateDevice(scope, device, olm.account);
  return device;
}

async function unlock(config: PublicConfig, user: string) {
  const identity = await readIdentity(config, user);
  if (!identity) throw new Error("That handle has no registered identity.");
  const scope = scopeFor(config);
  const master = await deriveMaster(await readPasskeySeed(), scope);
  if (master.publicKey !== identity.masterPubKey) {
    throw new Error("This passkey does not match the on-chain identity. Use the original synced passkey.");
  }
  return { master, scope, keyVersion: identity.keyVersion };
}

export async function signIn(config: PublicConfig, user: string): Promise<Device> {
  const { master, scope, keyVersion } = await unlock(config, user);
  return authorizeDevice(config, user, scope, keyVersion, master);
}

async function authorizeDevice(config: PublicConfig, user: string, scope: string, keyVersion: number, master: MasterIdentity) {
  const olm = await enrollOlm();
  const device = await issueDevice(scope, user, keyVersion, master, olm);
  await publishDevice(device.cert);
  await updateDeviceList(config, user, master, device.cert);
  await activateDevice(scopeFor(config), device, olm.account);
  return device;
}

export async function newRecoveryCode(config: PublicConfig, user: string) {
  if ((await readRecovery(config, user)).publicKey !== "0x") throw new Error("A recovery code is already configured.");
  return base64(crypto.getRandomValues(new Uint8Array(32)));
}

const recoveryMaster = async (config: PublicConfig, code: string) => deriveMaster(unbase64(code.trim()), `${scopeFor(config)}/recovery`);

async function forwardRecovery(config: PublicConfig, update: RecoveryUpdate, signer: MasterIdentity) {
  const signature = await signRegistry(signer, recoveryBytes(config, update));
  await submitRecovery(update, signature).catch(() => {
    // A missing relay response gives no information about on-chain execution.
  });
}

export async function enrollRecovery(config: PublicConfig, user: string, code: string) {
  const backup = await readRecovery(config, user);
  if (backup.publicKey !== "0x") throw new Error("A recovery code is already configured.");
  const { master, keyVersion } = await unlock(config, user);
  const recovery = await recoveryMaster(config, code);
  const update: RecoveryUpdate = {
    action: "set-recovery", handle: user, keyVersion, revision: (backup.revision + 1n).toString(),
    deadline: now() + 180, key: recovery.publicKey,
  };
  await forwardRecovery(config, update, master);
  const current = await readRecovery(config, user);
  if (current.revision !== BigInt(update.revision) || current.publicKey !== recovery.publicKey) {
    throw new Error("The registry did not confirm this recovery code.");
  }
}

export async function recoverIdentity(config: PublicConfig, user: string, code: string) {
  const [identity, backup] = await Promise.all([readIdentity(config, user), readRecovery(config, user)]);
  if (!identity || backup.publicKey === "0x") throw new Error("This handle has no enrolled recovery code.");
  const recovery = await recoveryMaster(config, code).catch(() => { throw new Error("Enter the complete recovery code."); });
  if (backup.publicKey !== recovery.publicKey) throw new Error("The recovery code does not match this handle.");
  const scope = scopeFor(config);
  const { seed, owner } = await createPasskey(user, true);
  const expected = await deriveMaster(seed, scope);
  const master = await deriveMaster(await readPasskeySeed(unbase64(owner.id).buffer), scope);
  if (master.publicKey !== expected.publicKey) throw new Error("The new passkey did not reproduce its identity.");
  const update: RecoveryUpdate = {
    action: "rotate-with-recovery", handle: user, keyVersion: identity.keyVersion, revision: backup.revision.toString(),
    deadline: now() + 180, key: master.publicKey,
  };
  await forwardRecovery(config, update, recovery);
  const rotated = await readIdentity(config, user);
  if (rotated?.masterPubKey !== master.publicKey || rotated.keyVersion !== identity.keyVersion + 1) {
    throw new Error("The registry did not confirm the new identity.");
  }
  return authorizeDevice(config, user, scope, rotated.keyVersion, master);
}

export async function listDevices(config: PublicConfig, user: string, confirmPasskey = false) {
  if (confirmPasskey) await unlock(config, user);
  const devices = await verifiedDirectory(config, user);
  return devices?.devices ?? [];
}

export async function revokeLinkedDevice(config: PublicConfig, user: string, deviceId: string) {
  const { master, scope, keyVersion } = await unlock(config, user);
  await updateDeviceList(config, user, master, undefined, deviceId);
  const command = await signRevocation(scope, { handle: user, keyVersion }, deviceId, master);
  await publishRevocation(command).catch(() => { /* The registry already excludes this device. */ });
}

export async function removeOwnDevice(config: PublicConfig, cert: Certificate) {
  const account = await readAccount(config, cert.handle);
  if (!account?.list.entries.some(entry => entry.id === deviceIdBytes(cert.deviceId))) return;
  const { master } = await unlock(config, cert.handle);
  await updateDeviceList(config, cert.handle, master, undefined, cert.deviceId);
}
