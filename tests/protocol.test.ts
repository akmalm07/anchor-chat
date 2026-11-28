import assert from "node:assert/strict";
import { test } from "node:test";
import { deriveMaster } from "../src/client/passkeys";
import {
  decryptMessage, encryptMessage, importDeviceSigner, importMaster, issueDevice, sign, signRevocation, verify,
  verifyCertificate, verifyRevocation,
} from "../src/protocol/crypto";
import { challengeBytes } from "../src/protocol/encoding";
import { certificate, clientFrame, now } from "../src/protocol/wire";

const scope = "84532:0x0101010101010101010101010101010101010101";
const seed = (byte: number) => new Uint8Array(32).fill(byte);

test("deterministically restores the master key and clears the supplied seed", async () => {
  const input = seed(7);
  const first = await deriveMaster(input, scope);
  const second = await deriveMaster(seed(7), scope);
  assert.equal(first.publicKey, second.publicKey);
  assert.notEqual(first.publicKey, (await deriveMaster(seed(8), scope)).publicKey);
  assert.notEqual(first.publicKey, (await deriveMaster(seed(7), "different registry")).publicKey);
  assert.equal(first.privateKey.extractable, false);
  assert.deepEqual(input, seed(0));
});

test("validates certificate and revocation signatures against the expected account and key version", async () => {
  const master = await deriveMaster(seed(7), scope);
  const device = await issueDevice(scope, "alice", 1, master);
  const cert = certificate.parse(device.cert);
  const verifier = await importMaster(master.publicKey);
  assert.equal(await verifyCertificate(scope, cert, verifier, "alice", 1), true);
  assert.equal(await verifyCertificate(scope, { ...cert, deviceId: crypto.randomUUID() }, verifier, "alice", 1), false);
  assert.equal(await verifyCertificate(scope, cert, verifier, "bob", 1), false);
  assert.equal(await verifyCertificate(scope, cert, verifier, "alice", 2), false);
  const command = await signRevocation(scope, cert, cert.deviceId, master);
  assert.equal(await verifyRevocation(scope, command, verifier, "alice", 1), true);
  assert.equal(await verifyRevocation(scope, { ...command, deviceId: crypto.randomUUID() }, verifier, "alice", 1), false);
  assert.equal(device.agreement.extractable, false);
  assert.equal(device.signing.extractable, false);
  assert.deepEqual(device.agreement.usages, ["deriveBits"]);
  assert.deepEqual(device.signing.usages, ["sign"]);
});

test("relay proof is bound to the nonce and the device", async () => {
  const master = await deriveMaster(seed(7), scope);
  const device = await issueDevice(scope, "alice", 1, master);
  const expires = now() + 30;
  const challenge = challengeBytes(scope, device.cert.handle, device.cert.deviceId, "nonce-1", expires);
  const signature = await sign(device.signing, challenge);
  const verifier = await importDeviceSigner(device.cert.signingPubKey);
  assert.equal(await verify(verifier, signature, challenge), true);
  assert.equal(await verify(verifier, signature, challengeBytes(scope, device.cert.handle, device.cert.deviceId, "nonce-2", expires)), false);
});

test("each envelope can be opened by its intended device and binds the message routing fields", async () => {
  const alice = await deriveMaster(seed(7), scope);
  const bob = await deriveMaster(seed(8), scope);
  const [sender, linked, target, wrong] = await Promise.all([
    issueDevice(scope, "alice", 1, alice), issueDevice(scope, "alice", 1, alice),
    issueDevice(scope, "bob", 1, bob), issueDevice(scope, "bob", 1, bob),
  ]);
  const header = {
    messageId: crypto.randomUUID(), senderHandle: "alice", senderDeviceId: sender.cert.deviceId,
    recipientHandle: "bob", timestamp: now(),
  };
  const text = "A message only these devices can open 🔐";
  const envelopes = await Promise.all([target, linked].map(device => encryptMessage(scope, {
    ...header, targetHandle: device.cert.handle, targetDeviceId: device.cert.deviceId,
  }, sender, device.cert, text)));
  clientFrame.parse({ type: "MSG_SEND", ...header, envelopes });
  const packet = { ...header, ...envelopes[0] };
  assert.equal(await decryptMessage(scope, packet, target, sender.cert), text);
  assert.equal(await decryptMessage(scope, { ...header, ...envelopes[1] }, linked, sender.cert), text);
  await assert.rejects(decryptMessage(scope, packet, wrong, sender.cert));
  await assert.rejects(decryptMessage(scope, { ...packet, timestamp: packet.timestamp + 1 }, target, sender.cert));
  await assert.rejects(decryptMessage("other scope", packet, target, sender.cert));
});
