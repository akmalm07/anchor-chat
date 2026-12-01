import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import fc from "fast-check";
import { initSync, enroll, encrypt, decrypt } from "../public/olm/anchor_olm.js";

initSync({ module: readFileSync(new URL("../public/olm/anchor_olm_bg.wasm", import.meta.url)) });

function device() {
  const { account, identity, prekeys } = JSON.parse(enroll());
  return { account: JSON.stringify(account), identity: identity as string, prekey: prekeys[0] as string };
}

function send(sender: ReturnType<typeof device>, peer: ReturnType<typeof device>, text: string, session?: string) {
  const result = JSON.parse(encrypt(session, sender.account, peer.identity, session ? undefined : peer.prekey,
    new TextEncoder().encode(text)));
  return { session: JSON.stringify(result.session), envelope: JSON.stringify(result.message), id: result.sessionId };
}

function receive(receiver: ReturnType<typeof device>, peer: ReturnType<typeof device>, envelope: string, session?: string) {
  const result = JSON.parse(decrypt(session, receiver.account, peer.identity, envelope));
  if (result.account) receiver.account = JSON.stringify(result.account);
  return { session: JSON.stringify(result.session), text: new TextDecoder().decode(Uint8Array.from(result.plaintext)), id: result.sessionId };
}

test("Olm handles offline and out-of-order messages using a distinct session for each device pair", () => {
  const alice = device();
  const bob = device();
  const linked = device();
  const first = send(alice, bob, "first");
  const second = send(alice, bob, "second", first.session);
  const otherDevice = send(alice, linked, "first");
  assert.notEqual(otherDevice.id, first.id);
  assert.throws(() => receive(linked, alice, first.envelope));
  const later = receive(bob, alice, second.envelope);
  assert.equal(later.text, "second");
  assert.equal(receive(bob, alice, first.envelope, later.session).text, "first");
  assert.equal(receive(linked, alice, otherDevice.envelope).text, "first");
});

test("consumed keys protect delivered ciphertext and a later DH exchange heals a passive state compromise", () => {
  const alice = device();
  const bob = device();
  const initial = send(alice, bob, "before compromise");
  const initialDelivery = receive(bob, alice, initial.envelope);
  const compromised = { ...bob };
  const compromisedSession = initialDelivery.session;
  assert.throws(() => receive(compromised, alice, initial.envelope, compromisedSession));
  assert.throws(() => receive(compromised, alice, initial.envelope));

  const reply = send(bob, alice, "rotate Bob's sending chain", initialDelivery.session);
  const aliceReply = receive(alice, bob, reply.envelope, initial.session);
  const recovered = send(alice, bob, "after a fresh DH exchange", aliceReply.session);
  assert.throws(() => receive(compromised, alice, recovered.envelope, compromisedSession));
  assert.equal(receive(bob, alice, recovered.envelope, reply.session).text, "after a fresh DH exchange");
});

test("the WASM parser rejects arbitrary unauthenticated ciphertext without consuming the valid session", () => {
  const alice = device();
  const bob = device();
  const initial = send(alice, bob, "start");
  const delivered = receive(bob, alice, initial.envelope);
  const reply = send(bob, alice, "reply", delivered.session);
  const acknowledged = receive(alice, bob, reply.envelope, initial.session);
  const next = send(alice, bob, "still usable", acknowledged.session);
  fc.assert(fc.property(fc.uint8Array({ minLength: 1, maxLength: 384 }), bytes => {
    const body = Buffer.from(bytes).toString("base64").replace(/=+$/, "");
    assert.throws(() => receive(bob, alice, JSON.stringify({ type: 1, body }), reply.session));
  }), { seed: 0x414e4348, numRuns: 256 });
  assert.equal(receive(bob, alice, next.envelope, reply.session).text, "still usable");
});
