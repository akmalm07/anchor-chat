import assert from "node:assert/strict";
import { test } from "node:test";
import fc from "fast-check";
import { deviceListUpdate } from "../src/protocol/device-list";
import { base64, unbase64, utf8 } from "../src/protocol/encoding";
import { JsonLimitError, parseJsonFrame, parseJsonStream } from "../src/protocol/json";
import { recoveryUpdate } from "../src/protocol/recovery";
import { b64, certificate, clientFrame, directory, MAX_DEVICES, MAX_FRAME_BYTES, packet, prekeyClaim, serverFrame } from "../src/protocol/wire";
import { readJson } from "../src/worker/environment";

const seed = 0x414e4348;
const id = "c2160025-487c-4a85-9403-12ff83d96e76";
const signature = base64(new Uint8Array(64));
const envelope = {
  targetHandle: "bob", targetDeviceId: id, protocol: "olm-v2", sessionId: base64(new Uint8Array(32)),
  messageType: 1, ciphertext: base64(new Uint8Array(32)), signature,
};
const send = {
  type: "MSG_SEND", messageId: id, senderHandle: "alice", senderDeviceId: id,
  recipientHandle: "bob", timestamp: 0,
};

test("wire schemas handle arbitrary bounded JSON without throwing or normalizing accepted objects", () => {
  const schemas = [certificate, clientFrame, serverFrame, directory, packet, prekeyClaim, recoveryUpdate, deviceListUpdate];
  fc.assert(fc.property(fc.jsonValue(), value => {
    const wire = parseJsonFrame(JSON.stringify(value));
    for (const schema of schemas) {
      const result = schema.safeParse(wire);
      if (result.success) assert.deepEqual(result.data, wire);
    }
  }), { seed, numRuns: 1_024 });
});

test("generated frames enforce cardinality and reject fields outside the signed format", () => {
  const max = MAX_DEVICES * 2 - 1;
  fc.assert(fc.property(fc.integer({ min: 0, max: max + 6 }), fc.jsonValue(), (count, unknown) => {
    const draft = { ...send, envelopes: Array.from({ length: count }, () => envelope) };
    assert.equal(clientFrame.safeParse(parseJsonFrame(JSON.stringify(draft))).success, count > 0 && count <= max);
    assert.equal(clientFrame.safeParse({ ...draft, unknown }).success, false);
  }), { seed, numRuns: 256 });
  assert.equal(clientFrame.safeParse({ ...send, messageId: id.toUpperCase(), envelopes: [envelope] }).success, false);
  assert.equal(clientFrame.safeParse({ ...send, envelopes: [{ ...envelope, protocol: "legacy" }] }).success, false);
});

test("base64url accepts byte round trips and rejects equivalent noncanonical encodings", () => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const encoded = b64(2, 192);
  fc.assert(fc.property(fc.uint8Array({ minLength: 1, maxLength: 144 }), bytes => {
    const value = base64(bytes);
    assert.deepEqual(unbase64(encoded.parse(value)), bytes);
    assert.equal(encoded.safeParse(value + "=").success, false);
    if (bytes.length % 3 !== 0) {
      const alias = value.slice(0, -1) + alphabet[alphabet.indexOf(value.at(-1)!) + 1];
      assert.equal(encoded.safeParse(alias).success, false);
    }
  }), { seed, numRuns: 512 });
});

test("stream and frame limits count UTF-8 bytes and preserve split Unicode characters", async () => {
  const stream = (bytes: Uint8Array, at: number) => new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes.subarray(0, at));
      controller.enqueue(bytes.subarray(at));
      controller.close();
    },
  });
  await fc.assert(fc.asyncProperty(fc.string({ unit: "grapheme", maxLength: 40 }), fc.nat(), async (text, offset) => {
    const bytes = utf8(JSON.stringify(text));
    assert.equal(await parseJsonStream(stream(bytes, offset % bytes.length), bytes.length), text);
    await assert.rejects(parseJsonStream(stream(bytes, offset % bytes.length), bytes.length - 1), JsonLimitError);
  }), { seed, numRuns: 128 });
  const boundary = '"é' + "a".repeat(MAX_FRAME_BYTES - 4) + '"';
  assert.equal((parseJsonFrame(boundary) as string).charAt(0), "é");
  assert.throws(() => parseJsonFrame(boundary.replace("é", "🙂")), JsonLimitError);
  const request = (body: BodyInit) => new Request("https://worker.test", {
    method: "POST", headers: { "Content-Type": "application/json" }, body,
  });
  await assert.rejects(readJson(request(new Uint8Array([34, 0xc0, 0x80, 34]))), { status: 400 });
  await assert.rejects(readJson(request('"é"'), 3), { status: 413 });
});
