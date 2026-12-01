import "fake-indexeddb/auto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { openDB } from "idb";
import { initSync, encrypt } from "../public/olm/anchor_olm.js";
import { deriveMaster } from "../src/client/passkeys";
import { encryptForDevice, enrollOlm, receiveOlm } from "../src/client/olm";
import { activateDevice, getLocalIdentity, readMessages, readRatchets } from "../src/client/storage";
import { issueDevice, sign } from "../src/protocol/crypto";
import { deviceEntry } from "../src/protocol/device-list";
import { packetBytes, scopeFor, utf8 } from "../src/protocol/encoding";
import { now, type PacketHeader, type PublicConfig } from "../src/protocol/wire";

initSync({ module: readFileSync(new URL("../public/olm/anchor_olm_bg.wasm", import.meta.url)) });

const config = {
  mode: "local", chainId: 31337, registry: "0x1111111111111111111111111111111111111111", rpcUrl: "http://localhost:8545",
} as const satisfies PublicConfig;
const scope = scopeFor(config);
const standard = (value: string) => value.replaceAll("-", "+").replaceAll("_", "/");
const urlSafe = (value: string) => value.replaceAll("+", "-").replaceAll("/", "_");

test("storage upgrade removes unbound peer state and preserves the account and history records", async () => {
  const legacy = await openDB("anchor-chat-v1", 4, {
    upgrade(db) {
      for (const store of ["identity", "ratchets", "deviceTrust", "contacts"]) db.createObjectStore(store);
      db.createObjectStore("messages", { keyPath: "id" });
    },
  });
  await legacy.put("ratchets", "old-account-record", "olm-account");
  await legacy.put("ratchets", "old-peer-record", "olm-peer:old-id");
  await legacy.put("messages", { id: "history" });
  legacy.close();
  await getLocalIdentity();
  const upgraded = await openDB("anchor-chat-v1");
  try {
    assert.equal(await upgraded.get("ratchets", "olm-peer:old-id"), undefined);
    assert.equal(await upgraded.get("ratchets", "olm-account"), "old-account-record");
    assert.deepEqual(await upgraded.get("messages", "history"), { id: "history" });
  } finally {
    upgraded.close();
  }
});

test("certified Olm sessions converge and an interrupted inbound write can be retried once", async t => {
  const [localKeys, remoteKeys] = await Promise.all([enrollOlm(), enrollOlm()]);
  const [localMaster, remoteMaster] = await Promise.all([
    deriveMaster(new Uint8Array(32).fill(1), scope), deriveMaster(new Uint8Array(32).fill(2), scope),
  ]);
  const [local, remote] = await Promise.all([
    issueDevice(scope, "alice", 1, localMaster, localKeys), issueDevice(scope, "bob", 1, remoteMaster, remoteKeys),
  ]);
  await activateDevice(scope, local, localKeys.account);
  // Browser Web Locks are exercised by the multi-tab smoke test.
  if (!navigator.locks) Object.defineProperty(navigator, "locks", { value: { request: (_name: string, work: () => unknown) => work() } });
  t.mock.method(globalThis, "fetch", async () => Response.json({ key: remote.cert.prekeys[0] }));
  const header = {
    messageId: crypto.randomUUID(), timestamp: now(), senderHandle: "alice", senderDeviceId: local.cert.deviceId,
    targetHandle: "bob", targetDeviceId: remote.cert.deviceId, recipientHandle: "bob",
  } satisfies PacketHeader;
  const outbound = await encryptForDevice(config, header, local, remote.cert, "local starts");
  const started = JSON.parse(encrypt(undefined, remoteKeys.account, standard(local.cert.devicePubKey),
    standard(local.cert.prekeys[0]), utf8("remote starts")));
  const packet = {
    ...header, messageId: crypto.randomUUID(), senderHandle: "bob", senderDeviceId: remote.cert.deviceId,
    targetHandle: "alice", targetDeviceId: local.cert.deviceId, recipientHandle: "alice",
    protocol: "olm-v2" as const, sessionId: urlSafe(started.sessionId), messageType: 0 as const,
    ciphertext: urlSafe(started.message.body),
  };
  const signed = { ...packet, signature: await sign(remote.signing, packetBytes(scope, packet)) };
  const peer = deviceEntry(config, remote.cert).certificateHash;
  const prior = await readRatchets(local, peer);
  const put = IDBObjectStore.prototype.put;
  const fault = t.mock.method(IDBObjectStore.prototype, "put", function (this: IDBObjectStore, ...args: Parameters<typeof put>) {
    if (this.name === "ratchets") throw new DOMException("Test storage interruption", "QuotaExceededError");
    return put.apply(this, args);
  });
  await assert.rejects(receiveOlm(config, signed, local, remote.cert), /Test storage interruption/);
  fault.mock.restore();
  assert.deepEqual(await readRatchets(local, peer), prior);
  assert.deepEqual(await readMessages(local), []);
  const reopened = await getLocalIdentity();
  assert.ok(reopened);
  assert.equal((await receiveOlm(config, signed, reopened.device, remote.cert))?.text, "remote starts");
  assert.equal(await receiveOlm(config, signed, reopened.device, remote.cert), null);
  assert.equal((await readMessages(reopened.device)).length, 1);
  const state = await readRatchets(reopened.device, peer);
  assert.equal(state.pair?.active, [outbound.sessionId, signed.sessionId].sort()[0]);
  assert.equal(Object.keys(state.pair?.sessions ?? {}).length, 2);

  const db = await openDB("anchor-chat-v1");
  try {
    const key = `olm-certified-peer:${peer}`;
    const otherPeer = "another-certified-peer";
    await db.put("ratchets", await db.get("ratchets", key), `olm-certified-peer:${otherPeer}`);
    await assert.rejects(readRatchets(reopened.device, otherPeer), /does not match its storage record/);
  } finally {
    db.close();
  }
});
