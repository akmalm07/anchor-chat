import assert from "node:assert/strict";
import { test } from "node:test";
import { deriveMaster } from "../src/client/passkeys";
import {
  importDeviceSigner, importMaster, issueDevice, sign, signRevocation, verify,
  verifyCertificate, verifyRevocation,
} from "../src/protocol/crypto";
import { base64, challengeBytes, packetBytes } from "../src/protocol/encoding";
import { deviceEntry, deviceListBytes } from "../src/protocol/device-list";
import { certificate, now } from "../src/protocol/wire";

const scope = "84532:0x0101010101010101010101010101010101010101";
const seed = (byte: number) => new Uint8Array(32).fill(byte);
const olm = { identity: base64(seed(42)), prekeys: Array.from({ length: 32 }, (_, index) => base64(seed(index))) };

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
  const device = await issueDevice(scope, "alice", 1, master, olm);
  const cert = certificate.parse(device.cert);
  const verifier = await importMaster(master.publicKey);
  assert.equal(await verifyCertificate(scope, cert, verifier, "alice", 1), true);
  assert.equal(await verifyCertificate(scope, { ...cert, deviceId: crypto.randomUUID() }, verifier, "alice", 1), false);
  assert.equal(await verifyCertificate(scope, cert, verifier, "bob", 1), false);
  assert.equal(await verifyCertificate(scope, cert, verifier, "alice", 2), false);
  const command = await signRevocation(scope, cert, cert.deviceId, master);
  assert.equal(await verifyRevocation(scope, command, verifier, "alice", 1), true);
  assert.equal(await verifyRevocation(scope, { ...command, deviceId: crypto.randomUUID() }, verifier, "alice", 1), false);
  assert.equal(device.signing.extractable, false);
  assert.deepEqual(device.signing.usages, ["sign"]);
});

test("relay proof is bound to the nonce and the device", async () => {
  const master = await deriveMaster(seed(7), scope);
  const device = await issueDevice(scope, "alice", 1, master, olm);
  const expires = now() + 30;
  const challenge = challengeBytes(scope, device.cert.handle, device.cert.deviceId, "nonce-1", expires);
  const signature = await sign(device.signing, challenge);
  const verifier = await importDeviceSigner(device.cert.signingPubKey);
  assert.equal(await verify(verifier, signature, challenge), true);
  assert.equal(await verify(verifier, signature, challengeBytes(scope, device.cert.handle, device.cert.deviceId, "nonce-2", expires)), false);
});

test("a signed Olm envelope binds the routing fields and the ratchet session", async () => {
  const device = await issueDevice(scope, "alice", 1, await deriveMaster(seed(7), scope), olm);
  const packet = {
    messageId: crypto.randomUUID(), timestamp: now(), senderHandle: "alice", recipientHandle: "bob",
    senderDeviceId: device.cert.deviceId, targetHandle: "bob", targetDeviceId: crypto.randomUUID(),
    protocol: "olm-v2" as const, messageType: 0 as const, sessionId: base64(seed(1)), ciphertext: base64(seed(2)),
  };
  const signature = await sign(device.signing, packetBytes(scope, packet));
  const verifier = await importDeviceSigner(device.cert.signingPubKey);
  assert.equal(await verify(verifier, signature, packetBytes(scope, packet)), true);
  assert.equal(await verify(verifier, signature, packetBytes(scope, { ...packet, sessionId: base64(seed(3)) })), false);
  assert.equal(await verify(verifier, signature, packetBytes(scope, { ...packet, targetDeviceId: crypto.randomUUID() })), false);
  assert.equal(await verify(verifier, signature, packetBytes("different registry", packet)), false);
});

test("a device signing key cannot authorize a registry enrollment", async () => {
  const config = {
    mode: "sepolia", chainId: 84532, registry: "0x0101010101010101010101010101010101010101", rpcUrl: "https://registry.test/",
  } as const;
  const master = await deriveMaster(seed(7), scope);
  const device = await issueDevice(scope, "alice", 1, master, olm);
  const bytes = deviceListBytes(config, {
    handle: "alice", keyVersion: 1, version: "2", deadline: now() + 180, entries: [deviceEntry(config, device.cert)],
  });
  const deviceProof = await sign(device.signing, bytes);
  assert.equal(await verify(await importDeviceSigner(device.cert.signingPubKey), deviceProof, bytes), true);
  assert.equal(await verify(await importMaster(master.publicKey), deviceProof, bytes), false);
});
