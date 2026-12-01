import { bytesToHex, hexToBytes, type Hex } from "viem";
import {
  base64, certificateBytes, handleHash, revocationBytes, unbase64,
} from "./encoding";
import {
  CERT_TTL, now, type Certificate, type Revocation,
} from "./wire";

const p256 = { name: "ECDSA", namedCurve: "P-256" };
const sha256 = { name: "ECDSA", hash: "SHA-256" };

export const importMaster = (value: Hex) => crypto.subtle.importKey("raw", Uint8Array.from(hexToBytes(value)), p256, false, ["verify"]);
export const importDeviceSigner = (value: string) => crypto.subtle.importKey("spki", unbase64(value), p256, false, ["verify"]);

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
  signing: CryptoKey;
  history: CryptoKey;
};

export async function issueDevice(scope: string, user: string, keyVersion: number, master: MasterIdentity,
  olm: { identity: string; prekeys: string[] }): Promise<Device> {
  const [signer, history] = await Promise.all([
    crypto.subtle.generateKey(p256, false, ["sign", "verify"]),
    crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
  ]);
  const issuedAt = now();
  const body = {
    version: 1 as const,
    userId: handleHash(user).slice(2),
    handle: user,
    deviceId: crypto.randomUUID(),
    devicePubKey: olm.identity,
    prekeys: olm.prekeys,
    signingPubKey: base64(new Uint8Array(await crypto.subtle.exportKey("spki", signer.publicKey))),
    keyVersion,
    issuedAt,
    expiresAt: issuedAt + CERT_TTL,
  };
  return {
    cert: { ...body, masterSignature: await sign(master.privateKey, certificateBytes(scope, body)) },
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
    if (unbase64(cert.devicePubKey).length !== 32 || cert.prekeys.some(key => unbase64(key).length !== 32)) return false;
    await importDeviceSigner(cert.signingPubKey);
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

export const rawPublicKeyHex = (bytes: ArrayBuffer) => bytesToHex(new Uint8Array(bytes));
