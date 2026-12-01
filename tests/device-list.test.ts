import "fake-indexeddb/auto";
import assert from "node:assert/strict";
import { test } from "node:test";
import { deriveMaster } from "../src/client/passkeys";
import { verifyCommittedCertificate } from "../src/client/api";
import { advanceDeviceTrust, recordDeviceTrust } from "../src/client/storage";
import { issueDevice } from "../src/protocol/crypto";
import { committedDevices, deviceEntry, onChainEntries } from "../src/protocol/device-list";
import { base64, scopeFor } from "../src/protocol/encoding";
import { now, type PublicConfig } from "../src/protocol/wire";

const config = {
  mode: "local", chainId: 31337, registry: "0x1111111111111111111111111111111111111111", rpcUrl: "http://localhost:8545",
} as const satisfies PublicConfig;

test("a relay directory can neither restore a removed certificate nor omit an active one", async () => {
  const scope = scopeFor(config);
  const master = await deriveMaster(new Uint8Array(32).fill(7), scope);
  const olm = { identity: base64(new Uint8Array(32)), prekeys: Array.from({ length: 32 }, (_, index) => base64(new Uint8Array(32).fill(index))) };
  const active = (await issueDevice(scope, "alice", 1, master, olm)).cert;
  const removed = (await issueDevice(scope, "alice", 1, master, olm)).cert;
  const entries = onChainEntries([deviceEntry(config, active)]);
  assert.deepEqual(committedDevices(config, entries, [removed, active], now()), [active]);
  assert.throws(() => committedDevices(config, entries, [removed], now()), /Sending is paused/);
  assert.throws(() => committedDevices(config, entries, [{ ...active, signingPubKey: removed.signingPubKey }], now()), /Sending is paused/);
  assert.deepEqual(committedDevices(config, entries, [], active.expiresAt), []);
});

test("fresh storage connections retain verified revocation and reject rollback", async () => {
  const time = now();
  const saved = { keyVersion: 1, version: 2n, commitment: "second", revoked: [{ id: "revoked", expires: time + 60 }] };
  await recordDeviceTrust("scope:alice", saved, time);
  // Each storage call closes its database connection before returning.
  assert.deepEqual(await recordDeviceTrust("scope:alice", { ...saved, revoked: [] }, time), new Set(["revoked"]));
  await assert.rejects(recordDeviceTrust("scope:alice", { ...saved, version: 1n }, time), /older or conflicting/);
  await assert.rejects(recordDeviceTrust("scope:alice", { ...saved, commitment: "fork" }, time), /older or conflicting/);
  assert.deepEqual(advanceDeviceTrust(saved, { ...saved, revoked: [] }, time + 60).revoked, []);
});

test("incoming certificates require current registry membership even with a valid master signature", async () => {
  const time = now();
  const scope = scopeFor(config);
  const master = await deriveMaster(new Uint8Array(32).fill(9), scope);
  const olm = { identity: base64(new Uint8Array(32)), prekeys: Array.from({ length: 32 }, (_, index) => base64(new Uint8Array(32).fill(index))) };
  const active = (await issueDevice(scope, "receiver", 1, master, olm)).cert;
  const pending = (await issueDevice(scope, "receiver", 1, master, olm)).cert;
  const before = {
    owner: config.registry, masterPubKey: master.publicKey, keyVersion: 1,
    list: { version: 1n, commitment: `0x${"a".repeat(64)}` as const, entries: onChainEntries([deviceEntry(config, active)]) },
  };
  assert.equal(await verifyCommittedCertificate(config, active, before, time), true);
  assert.equal(await verifyCommittedCertificate(config, pending, before, time), false);
  assert.equal(await verifyCommittedCertificate(config, { ...active, signingPubKey: pending.signingPubKey }, before, time), false);
  const after = { ...before, list: { version: 2n, commitment: `0x${"b".repeat(64)}` as const, entries: [] } };
  assert.equal(await verifyCommittedCertificate(config, active, after, time), false);
  await assert.rejects(verifyCommittedCertificate(config, active, before, time), /older or conflicting/);
});
