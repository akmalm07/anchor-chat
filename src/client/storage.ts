import { openDB, type DBSchema } from "idb";
import type { Device } from "@/protocol/crypto";
import { base64, unbase64, utf8 } from "@/protocol/encoding";

export type Message = {
  id: string;
  peer: string;
  sender: string;
  timestamp: number;
  text: string;
};

type LocalIdentity = { scope: string; device: Device };
type StoredMessage = { id: string; iv: string; sealed: string };
interface ChatDB extends DBSchema {
  identity: { key: "active"; value: LocalIdentity };
  messages: { key: string; value: StoredMessage };
  ratchets: { key: string; value: StoredMessage };
  contacts: { key: string; value: string };
  deviceTrust: { key: string; value: {
    keyVersion: number; version: bigint; commitment: string; revoked: { id: string; expires: number }[];
  } };
}

const database = () => openDB<ChatDB>("anchor-chat-v1", 5, {
  upgrade(db, previous, _next, transaction) {
    if (previous < 1) {
      db.createObjectStore("identity");
      db.createObjectStore("messages", { keyPath: "id" });
    }
    if (previous < 2) db.createObjectStore("deviceTrust");
    if (previous < 3) db.createObjectStore("ratchets");
    if (previous < 4) db.createObjectStore("contacts");
    if (previous >= 3 && previous < 5) {
      const store = transaction.objectStore("ratchets");
      void store.delete(IDBKeyRange.bound("olm-peer:", "olm-peer;")).catch(() => transaction.abort());
    }
  },
});

export async function readContactPin(key: string) {
  const db = await database();
  try { return await db.get("contacts", key); } finally { db.close(); }
}

export async function saveContactPin(key: string, fingerprint: string) {
  const db = await database();
  try {
    const tx = db.transaction("contacts", "readwrite", { durability: "strict" });
    await Promise.all([tx.store.put(fingerprint, key), tx.done]);
  } finally {
    db.close();
  }
}

export function advanceDeviceTrust(
  previous: ChatDB["deviceTrust"]["value"] | undefined,
  next: ChatDB["deviceTrust"]["value"],
  time: number,
) {
  if (previous && (next.keyVersion < previous.keyVersion || (next.keyVersion === previous.keyVersion &&
    (next.version < previous.version || (next.version === previous.version && next.commitment !== previous.commitment))))) {
    throw new Error("The registry returned an older or conflicting device list. Sending is paused.");
  }
  const retained = previous?.keyVersion === next.keyVersion ? previous.revoked : [];
  const revoked = new Map<string, number>();
  for (const item of [...retained, ...next.revoked]) {
    if (item.expires > time) revoked.set(item.id, Math.max(revoked.get(item.id) ?? 0, item.expires));
  }
  return { ...next, revoked: [...revoked].map(([id, expires]) => ({ id, expires })) };
}

export async function recordDeviceTrust(key: string, next: ChatDB["deviceTrust"]["value"], time: number) {
  const db = await database();
  try {
    const tx = db.transaction("deviceTrust", "readwrite", { durability: "strict" });
    const saved = advanceDeviceTrust(await tx.store.get(key), next, time);
    await tx.store.put(saved, key);
    await tx.done;
    return new Set(saved.revoked.map(item => item.id));
  } finally {
    db.close();
  }
}

export async function getLocalIdentity() {
  const db = await database();
  try {
    return await db.get("identity", "active");
  } finally {
    db.close();
  }
}

export async function activateDevice(scope: string, device: Device, account: string) {
  const initial = await seal(device, "olm-account", account);
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages", "ratchets"], "readwrite", { durability: "strict" });
    await tx.objectStore("ratchets").clear();
    await Promise.all([
      tx.objectStore("messages").clear(), tx.objectStore("identity").put({ scope, device }, "active"),
      tx.objectStore("ratchets").put(initial, initial.id), tx.done,
    ]);
  } finally {
    db.close();
  }
}

export async function clearDevice(deviceId: string) {
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages", "ratchets"], "readwrite", { durability: "strict" });
    if ((await tx.objectStore("identity").get("active"))?.device.cert.deviceId === deviceId) {
      await Promise.all([tx.objectStore("identity").clear(), tx.objectStore("messages").clear(), tx.objectStore("ratchets").clear()]);
    }
    await tx.done;
  } finally {
    db.close();
  }
}

async function seal(device: Device, id: string, value: string): Promise<StoredMessage> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = utf8(value);
  let encrypted: ArrayBuffer;
  try {
    encrypted = await crypto.subtle.encrypt({
      name: "AES-GCM", iv, additionalData: utf8(id),
    }, device.history, plaintext);
  } finally {
    plaintext.fill(0);
  }

  return { id, iv: base64(iv), sealed: base64(new Uint8Array(encrypted)) };
}

async function openSealed(device: Device, item: StoredMessage, expectedId = item.id) {
  if (item.id !== expectedId) throw new Error("Encrypted state does not match its storage record.");
  const plaintext = new Uint8Array(await crypto.subtle.decrypt({
    name: "AES-GCM", iv: unbase64(item.iv), additionalData: utf8(expectedId),
  }, device.history, unbase64(item.sealed)));
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
  } finally {
    plaintext.fill(0);
  }
}

export type DevicePair = { active: string; sessions: Record<string, string> };
const peerRecord = (peer: string) => `olm-certified-peer:${peer}`;

export async function readRatchets(device: Device, peer: string, messageId?: string) {
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages", "ratchets"], "readonly");
    const [identity, account, pair, known] = await Promise.all([
      tx.objectStore("identity").get("active"),
      tx.objectStore("ratchets").get("olm-account"),
      tx.objectStore("ratchets").get(peerRecord(peer)),
      messageId ? tx.objectStore("messages").getKey(messageId) : undefined,
    ]);
    if (identity?.device.cert.deviceId !== device.cert.deviceId || !account) throw new Error("Device encryption state is unavailable. Sign in again.");
    return {
      account: await openSealed(device, account, "olm-account"),
      pair: pair ? JSON.parse(await openSealed(device, pair, peerRecord(peer))) as DevicePair : undefined,
      duplicate: known !== undefined,
    };
  } finally {
    db.close();
  }
}

export async function saveMessage(device: Device, message?: Message, state?: { peer: string; pair: DevicePair; account?: string }) {
  const [savedMessage, pair, account] = await Promise.all([
    message && seal(device, message.id, JSON.stringify(message)),
    state && seal(device, peerRecord(state.peer), JSON.stringify(state.pair)),
    state?.account && seal(device, "olm-account", state.account),
  ]);
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages", "ratchets"], "readwrite", { durability: "strict" });
    const done = tx.done;
    void done.catch(() => {});
    try {
      const active = await tx.objectStore("identity").get("active");
      if (active?.device.cert.deviceId !== device.cert.deviceId) throw new Error("This device has signed out.");
      const messages = tx.objectStore("messages");
      if (savedMessage && !await messages.getKey(savedMessage.id)) {
        await messages.add(savedMessage);
      }
      if (pair) await tx.objectStore("ratchets").put(pair, pair.id);
      if (account) await tx.objectStore("ratchets").put(account, account.id);
      await done;
    } catch (error) {
      try { tx.abort(); } catch { /* The transaction may already be closed. */ }
      await done.catch(() => {});
      throw error;
    }
  } finally {
    db.close();
  }
}

export async function readMessages(device: Device): Promise<Message[]> {
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages"], "readonly");
    if ((await tx.objectStore("identity").get("active"))?.device.cert.deviceId !== device.cert.deviceId) return [];
    const messages = await tx.objectStore("messages").getAll();
    const recovered = await Promise.allSettled(messages.map(async item => {
      return JSON.parse(await openSealed(device, item)) as Message;
    }));
    return recovered.flatMap(result => result.status === "fulfilled" ? [result.value] : []);
  } finally {
    db.close();
  }
}
