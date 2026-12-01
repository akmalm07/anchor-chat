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
  deviceTrust: { key: string; value: {
    keyVersion: number; version: bigint; commitment: string; revoked: { id: string; expires: number }[];
  } };
}

const database = () => openDB<ChatDB>("anchor-chat-v1", 2, {
  upgrade(db, previous) {
    if (previous < 1) {
      db.createObjectStore("identity");
      db.createObjectStore("messages", { keyPath: "id" });
    }
    db.createObjectStore("deviceTrust");
  },
});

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
    const tx = db.transaction("deviceTrust", "readwrite");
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

export async function activateDevice(scope: string, device: Device) {
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages"], "readwrite");
    await Promise.all([tx.objectStore("messages").clear(), tx.objectStore("identity").put({ scope, device }, "active"), tx.done]);
  } finally {
    db.close();
  }
}

export async function clearDevice(deviceId: string) {
  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages"], "readwrite");
    if ((await tx.objectStore("identity").get("active"))?.device.cert.deviceId === deviceId) {
      await Promise.all([tx.objectStore("identity").clear(), tx.objectStore("messages").clear()]);
    }
    await tx.done;
  } finally {
    db.close();
  }
}

export async function saveMessage(device: Device, message: Message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = utf8(JSON.stringify(message));
  let encrypted: ArrayBuffer;
  try {
    encrypted = await crypto.subtle.encrypt({
      name: "AES-GCM", iv, additionalData: utf8(message.id),
    }, device.history, plaintext);
  } finally {
    plaintext.fill(0);
  }

  const db = await database();
  try {
    const tx = db.transaction(["identity", "messages"], "readwrite");
    const active = await tx.objectStore("identity").get("active");
    if (active?.device.cert.deviceId !== device.cert.deviceId) throw new Error("This device has signed out.");
    const messages = tx.objectStore("messages");
    if (!await messages.getKey(message.id)) {
      await messages.add({ id: message.id, iv: base64(iv), sealed: base64(new Uint8Array(encrypted)) });
    }
    await tx.done;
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
      const value = await crypto.subtle.decrypt({
        name: "AES-GCM", iv: unbase64(item.iv), additionalData: utf8(item.id),
      }, device.history, unbase64(item.sealed));
      return JSON.parse(new TextDecoder().decode(value)) as Message;
    }));
    return recovered.flatMap(result => result.status === "fulfilled" ? [result.value] : []);
  } finally {
    db.close();
  }
}
