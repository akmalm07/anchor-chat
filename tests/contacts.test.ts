import "fake-indexeddb/auto";
import assert from "node:assert/strict";
import { test } from "node:test";
import { assertContactUnchanged, contactFingerprint } from "../src/client/contacts";
import { saveContactPin } from "../src/client/storage";
import { scopeFor } from "../src/protocol/encoding";
import type { PublicConfig } from "../src/protocol/wire";

const config = {
  mode: "local", chainId: 31337, registry: "0x1111111111111111111111111111111111111111", rpcUrl: "http://localhost:8545",
} as const satisfies PublicConfig;
const scope = scopeFor(config);
const alice = { handle: "alice", keyVersion: 1, masterPubKey: "0x04aa" };
const bob = { handle: "bob", keyVersion: 1, masterPubKey: "0x04bb" };

test("contact verification is symmetric and binds scope, handle and key version", async () => {
  const number = await contactFingerprint(scope, alice, bob);
  assert.equal(number, await contactFingerprint(scope, bob, alice));
  assert.notEqual(number, await contactFingerprint(scope, alice, { ...bob, keyVersion: 2 }));
  assert.notEqual(number, await contactFingerprint(scope, alice, { ...bob, handle: "bobb" }));
  assert.notEqual(number, await contactFingerprint("other scope", alice, bob));
});

test("a stored contact pin blocks identity changes until explicitly replaced", async () => {
  const key = JSON.stringify([scope, alice.handle, bob.handle]);
  const rotated = { ...bob, masterPubKey: "0x04cc", keyVersion: 2 };
  await assertContactUnchanged(config, alice.handle, bob.handle, alice, bob);
  await saveContactPin(key, await contactFingerprint(scope, alice, bob));
  await assertContactUnchanged(config, alice.handle, bob.handle, alice, bob);
  await assert.rejects(assertContactUnchanged(config, alice.handle, bob.handle, alice, rotated), /Verify the new identity/);
  await saveContactPin(key, await contactFingerprint(scope, alice, rotated));
  await assertContactUnchanged(config, alice.handle, bob.handle, alice, rotated);
});
