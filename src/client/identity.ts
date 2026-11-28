import { issueDevice, signRevocation, type Device } from "@/protocol/crypto";
import { scopeFor } from "@/protocol/encoding";
import { readIdentity } from "@/protocol/registry";
import type { PublicConfig } from "@/protocol/wire";
import { publishDevice, publishRevocation, registerIdentity, verifiedDirectory } from "./api";
import { createPasskey, deriveMaster, readPasskeySeed } from "./passkeys";
import { activateDevice } from "./storage";

export async function signUp(config: PublicConfig, user: string, onRegistration: () => void): Promise<Device> {
  if (await readIdentity(config, user)) throw new Error("That handle is already registered. Sign in or choose another handle.");
  const { seed, owner } = await createPasskey(user);
  const scope = scopeFor(config);
  const { device, masterPubKey } = await (async () => {
    const master = await deriveMaster(seed, scope);
    return { device: await issueDevice(scope, user, 1, master), masterPubKey: master.publicKey };
  })();
  onRegistration();
  await registerIdentity(config, device.cert, masterPubKey, owner);
  await publishDevice(device.cert);
  await activateDevice(scope, device);
  return device;
}

async function unlock(config: PublicConfig, user: string) {
  const identity = await readIdentity(config, user);
  if (!identity) throw new Error("That handle has no registered identity.");
  const scope = scopeFor(config);
  const master = await deriveMaster(await readPasskeySeed(user), scope);
  if (master.publicKey !== identity.masterPubKey) {
    throw new Error("This passkey does not match the on-chain identity. Use the original synced passkey.");
  }
  return { master, scope, keyVersion: identity.keyVersion };
}

export async function signIn(config: PublicConfig, user: string): Promise<Device> {
  const device = await (async () => {
    const { master, scope, keyVersion } = await unlock(config, user);
    return issueDevice(scope, user, keyVersion, master);
  })();
  await publishDevice(device.cert);
  await activateDevice(scopeFor(config), device);
  return device;
}

export async function listDevices(config: PublicConfig, user: string, confirmPasskey = false) {
  if (confirmPasskey) await unlock(config, user);
  const devices = await verifiedDirectory(config, user);
  return devices?.devices ?? [];
}

export async function revokeLinkedDevice(config: PublicConfig, user: string, deviceId: string) {
  const command = await (async () => {
    const { master, scope, keyVersion } = await unlock(config, user);
    return signRevocation(scope, { handle: user, keyVersion }, deviceId, master);
  })();
  await publishRevocation(command);
}
