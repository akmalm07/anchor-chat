import initialize, { enroll, encrypt, decrypt } from "../../public/olm/anchor_olm.js";
import { base64, packetBytes, scopeFor, unbase64, utf8 } from "@/protocol/encoding";
import { importDeviceSigner, sign, verify, type Device } from "@/protocol/crypto";
import { deviceEntry } from "@/protocol/device-list";
import { MAX_TEXT_BYTES, type Certificate, type Envelope, type Packet, type PacketHeader, type PublicConfig } from "@/protocol/wire";
import { claimPrekey } from "./api";
import { readRatchets, saveMessage } from "./storage";

type Enrolled = { account: unknown; identity: string; prekeys: string[] };
type OlmMessage = { type: 0 | 1; body: string };
type Sent = { sessionId: string; session: unknown; message: OlmMessage };
type Received = { sessionId: string; session: unknown; account: unknown; plaintext: number[] };
let loading: ReturnType<typeof initialize> | undefined;
const ready = () => loading ??= initialize({ module_or_path: "/olm/anchor_olm_bg.wasm" });
const urlSafe = (value: string) => value.replaceAll("+", "-").replaceAll("/", "_");

export async function enrollOlm() {
  await ready();
  const { account, identity, prekeys } = JSON.parse(enroll()) as Enrolled;
  return { account: JSON.stringify(account), identity: urlSafe(identity), prekeys: prekeys.map(urlSafe) };
}

const standard = (value: string) => value.replaceAll("-", "+").replaceAll("_", "/");
const deviceLock = <T>(device: Device, operation: () => Promise<T>) =>
  navigator.locks.request(`anchor-chat/olm/${device.cert.deviceId}`, operation);

export async function encryptForDevice(config: PublicConfig, header: PacketHeader, sender: Device, target: Certificate, text: string): Promise<Envelope> {
  await ready();
  const plaintext = utf8(text);
  if (!plaintext.length || plaintext.length > MAX_TEXT_BYTES) throw new Error("The message must be between 1 and 4,096 bytes.");
  try {
    return await deviceLock(sender, async () => {
      const peer = deviceEntry(config, target).certificateHash;
      const { account, pair } = await readRatchets(sender, peer);
      const prekey = pair ? undefined : standard(await claimPrekey(config, sender, target));
      const outcome = JSON.parse(encrypt(pair?.sessions[pair.active], account, standard(target.devicePubKey), prekey, plaintext)) as Sent;
      const sessionId = urlSafe(outcome.sessionId);
      const sealed = {
        protocol: "olm-v2" as const, sessionId, messageType: outcome.message.type, ciphertext: urlSafe(outcome.message.body),
      };
      const signature = await sign(sender.signing, packetBytes(scopeFor(config), { ...header, ...sealed }));
      await saveMessage(sender, undefined, {
        peer, pair: { active: sessionId, sessions: { ...pair?.sessions, [sessionId]: JSON.stringify(outcome.session) } },
      });
      return { targetHandle: target.handle, targetDeviceId: target.deviceId, ...sealed, signature };
    });
  } finally {
    plaintext.fill(0);
  }
}

export async function receiveOlm(config: PublicConfig, packet: Packet, receiver: Device, sender: Certificate) {
  if (packet.targetHandle !== receiver.cert.handle || packet.targetDeviceId !== receiver.cert.deviceId ||
      packet.senderHandle !== sender.handle || packet.senderDeviceId !== sender.deviceId ||
      (packet.targetHandle !== packet.recipientHandle && packet.targetHandle !== packet.senderHandle)) {
    throw new Error("The message was addressed to another device.");
  }
  if (!await verify(await importDeviceSigner(sender.signingPubKey), packet.signature, packetBytes(scopeFor(config), packet))) {
    throw new Error("Message signature is invalid.");
  }
  await ready();
  return deviceLock(receiver, async () => {
    const id = `${packet.senderHandle}:${packet.messageId}`;
    const peer = deviceEntry(config, sender).certificateHash;
    const { account, pair, duplicate } = await readRatchets(receiver, peer, id);
    if (duplicate) return null;
    const existing = pair?.sessions[packet.sessionId];
    if (!existing && Object.keys(pair?.sessions ?? {}).length >= 2) throw new Error("Too many sessions for this device pair.");
    const outcome = JSON.parse(decrypt(existing, account, standard(sender.devicePubKey),
      JSON.stringify({ type: packet.messageType, body: standard(base64(unbase64(packet.ciphertext))) }))) as Received;
    if (urlSafe(outcome.sessionId) !== packet.sessionId) throw new Error("The authenticated session ID does not match.");
    const plaintext = Uint8Array.from(outcome.plaintext);
    outcome.plaintext.fill(0);
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
    } finally {
      plaintext.fill(0);
    }
    const message = {
      id, peer: packet.senderHandle === receiver.cert.handle ? packet.recipientHandle : packet.senderHandle,
      sender: packet.senderHandle, timestamp: packet.timestamp,
      text,
    };
    await saveMessage(receiver, message, {
      peer, account: outcome.account ? JSON.stringify(outcome.account) : undefined,
      pair: {
        active: pair && pair.active < packet.sessionId ? pair.active : packet.sessionId,
        sessions: { ...pair?.sessions, [packet.sessionId]: JSON.stringify(outcome.session) },
      },
    });
    return message;
  });
}
