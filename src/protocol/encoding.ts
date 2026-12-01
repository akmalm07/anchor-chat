import { keccak256, stringToHex } from "viem";
import type { CertificateBody, Packet, PacketHeader, PublicConfig, Revocation } from "./wire";

export const utf8 = (value: string) => new TextEncoder().encode(value);

export function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function unbase64(value: string): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), byte => byte.charCodeAt(0));
  if (base64(bytes) !== value) throw new Error("Invalid base64url encoding.");
  return bytes;
}

export const handleHash = (value: string) => keccak256(stringToHex(value));
export const scopeFor = (config: PublicConfig) => `${config.chainId}:${config.registry.toLowerCase()}`;

function canonical(label: string, scope: string, fields: readonly (number | string)[]) {
  return utf8(JSON.stringify([`anchor-chat/v1/${label}`, scope, ...fields]));
}

export function certificateBytes(scope: string, cert: CertificateBody) {
  return canonical("device-certificate", scope, [
    cert.version, cert.userId, cert.handle, cert.deviceId, cert.devicePubKey,
    cert.signingPubKey, cert.keyVersion, cert.issuedAt, cert.expiresAt, ...cert.prekeys,
  ]);
}

export function revocationBytes(scope: string, command: Omit<Revocation, "masterSignature">) {
  return canonical("revoke-device", scope, [command.handle, command.deviceId, command.keyVersion, command.issuedAt]);
}

export function challengeBytes(scope: string, handle: string, deviceId: string, nonce: string, expiresAt: number) {
  return canonical("relay-auth", scope, [handle, deviceId, nonce, expiresAt]);
}

function packetFields(packet: PacketHeader) {
  return [
    packet.messageId, packet.senderHandle, packet.senderDeviceId, packet.recipientHandle,
    packet.timestamp, packet.targetHandle, packet.targetDeviceId,
  ];
}

export function prekeyClaimBytes(scope: string, sender: CertificateBody, target: string, deviceId: string) {
  return canonical("claim-olm-prekey", scope, [sender.handle, sender.deviceId, target, deviceId]);
}

export function packetBytes(scope: string, packet: Omit<Packet, "signature">) {
  return canonical("message-signature", scope, [
    ...packetFields(packet), packet.protocol, packet.sessionId, packet.messageType, packet.ciphertext,
  ]);
}
