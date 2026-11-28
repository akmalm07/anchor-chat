import { bytesToHex, hexToBytes, type Hex } from "viem";
import {
  base64, certificateBytes, handleHash, packetAad, packetBytes, revocationBytes, unbase64, utf8,
} from "./encoding";
import {
  CERT_TTL, MAX_TEXT_BYTES, now, type Certificate, type Envelope, type Packet, type PacketHeader, type Revocation,
} from "./wire";

const p256 = { name: "ECDSA", namedCurve: "P-256" };
const ecdh = { name: "ECDH", namedCurve: "P-256" };
const sha256 = { name: "ECDSA", hash: "SHA-256" };

export const importMaster = (value: Hex) => crypto.subtle.importKey("raw", Uint8Array.from(hexToBytes(value)), p256, false, ["verify"]);
export const importDeviceSigner = (value: string) => crypto.subtle.importKey("spki", unbase64(value), p256, false, ["verify"]);
const importDeviceAgreement = (value: string) => crypto.subtle.importKey("spki", unbase64(value), ecdh, false, []);

export async function sign(key: CryptoKey, data: Uint8Array<ArrayBuffer>) {
  return base64(new Uint8Array(await crypto.subtle.sign(sha256, key, data)));
}

export async function verify(key: CryptoKey, signature: string, data: Uint8Array<ArrayBuffer>) {
  try {
    return await crypto.subtle.verify(sha256, key, unbase64(signature), data);
  } catch {
    return false;
  }
}

export type MasterIdentity = { publicKey: Hex; privateKey: CryptoKey };
export type Device = {
  cert: Certificate;
  agreement: CryptoKey;
  signing: CryptoKey;
  history: CryptoKey;
};

export async function issueDevice(scope: string, user: string, keyVersion: number, master: MasterIdentity): Promise<Device> {
  const [agreement, signer, history] = await Promise.all([
    crypto.subtle.generateKey(ecdh, false, ["deriveBits"]),
    crypto.subtle.generateKey(p256, false, ["sign", "verify"]),
    crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
  ]);
  const issuedAt = now();
  const body = {
    version: 1 as const,
    userId: handleHash(user).slice(2),
    handle: user,
    deviceId: crypto.randomUUID(),
    devicePubKey: base64(new Uint8Array(await crypto.subtle.exportKey("spki", agreement.publicKey))),
    signingPubKey: base64(new Uint8Array(await crypto.subtle.exportKey("spki", signer.publicKey))),
    keyVersion,
    issuedAt,
    expiresAt: issuedAt + CERT_TTL,
  };
  return {
    cert: { ...body, masterSignature: await sign(master.privateKey, certificateBytes(scope, body)) },
    agreement: agreement.privateKey,
    signing: signer.privateKey,
    history,
  };
}

export function certificateCurrent(cert: Certificate, user: string, version: number, time = now()) {
  return cert.handle === user && cert.userId === handleHash(user).slice(2) && cert.keyVersion === version &&
    cert.issuedAt <= time + 60 && cert.expiresAt > time &&
    cert.expiresAt > cert.issuedAt && cert.expiresAt - cert.issuedAt <= CERT_TTL;
}

export async function verifyCertificate(scope: string, cert: Certificate, master: CryptoKey, user: string, version: number) {
  if (!certificateCurrent(cert, user, version)) return false;
  if (!await verify(master, cert.masterSignature, certificateBytes(scope, cert))) return false;
  try {
    await Promise.all([importDeviceAgreement(cert.devicePubKey), importDeviceSigner(cert.signingPubKey)]);
    return true;
  } catch {
    return false;
  }
}

export async function signRevocation(scope: string, author: Pick<Certificate, "handle" | "keyVersion">, deviceId: string, master: MasterIdentity) {
  const body = { handle: author.handle, deviceId, keyVersion: author.keyVersion, issuedAt: now() };
  return { ...body, masterSignature: await sign(master.privateKey, revocationBytes(scope, body)) };
}

export function verifyRevocation(scope: string, command: Revocation, master: CryptoKey, user: string, version: number) {
  if (command.handle !== user || command.keyVersion !== version || command.issuedAt > now() + 60) return false;
  return verify(master, command.masterSignature, revocationBytes(scope, command));
}

async function messageKey(local: CryptoKey, peer: string, aad: Uint8Array<ArrayBuffer>) {
  const publicKey = await importDeviceAgreement(peer);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ ...ecdh, public: publicKey }, local, 256));
  try {
    const hkdf = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: utf8("anchor-chat/v1/message-key"), info: aad },
      hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
  } finally {
    secret.fill(0);
  }
}

export async function encryptMessage(scope: string, header: PacketHeader, sender: Device, target: Certificate, text: string): Promise<Envelope> {
  const plaintext = utf8(text);
  if (!plaintext.length || plaintext.length > MAX_TEXT_BYTES) throw new Error("The message must be between 1 and 4,096 bytes.");
  const aad = packetAad(scope, header);
  const key = await messageKey(sender.agreement, target.devicePubKey, aad);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  let ciphertext: ArrayBuffer;
  try {
    ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plaintext);
  } finally {
    plaintext.fill(0);
  }
  const sealed = { iv: base64(iv), ciphertext: base64(new Uint8Array(ciphertext)) };
  return {
    targetHandle: header.targetHandle,
    targetDeviceId: header.targetDeviceId,
    ...sealed,
    signature: await sign(sender.signing, packetBytes(scope, { ...header, ...sealed })),
  };
}

export async function decryptMessage(scope: string, packet: Packet, receiver: Device, sender: Certificate) {
  if (packet.targetHandle !== receiver.cert.handle || packet.targetDeviceId !== receiver.cert.deviceId ||
      packet.senderHandle !== sender.handle || packet.senderDeviceId !== sender.deviceId ||
      (packet.targetHandle !== packet.recipientHandle && packet.targetHandle !== packet.senderHandle)) {
    throw new Error("The message was addressed to another device.");
  }
  const signer = await importDeviceSigner(sender.signingPubKey);
  if (!await verify(signer, packet.signature, packetBytes(scope, packet))) throw new Error("Message signature is invalid.");
  const aad = packetAad(scope, packet);
  const key = await messageKey(receiver.agreement, sender.devicePubKey, aad);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unbase64(packet.iv), additionalData: aad }, key, unbase64(packet.ciphertext),
  );
  return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
}

export const rawPublicKeyHex = (bytes: ArrayBuffer) => bytesToHex(new Uint8Array(bytes));
