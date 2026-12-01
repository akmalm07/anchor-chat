import { z } from "zod";
import { unbase64 } from "./encoding";

export const CERT_TTL = 30 * 24 * 60 * 60;
export const QUEUE_TTL = 7 * 24 * 60 * 60;
export const AUTH_TTL = 30;
export const MAX_DEVICES = 8;
export const MAX_TEXT_BYTES = 4096;
export const MAX_FRAME_BYTES = 100_000;
export const MAX_MAILBOX_MESSAGES = 750;
export const now = () => Math.floor(Date.now() / 1000);

export const handle = z.string().regex(/^[a-z][a-z0-9_]{2,23}$/);
export function normalizeHandle(value: string) {
  const result = handle.safeParse(value.trim().replace(/^@/, "").toLowerCase());
  if (!result.success) throw new Error("Enter a handle with 3–24 letters, numbers, or underscores, starting with a letter.");
  return result.data;
}
export const uuid = z.uuidv4().refine(value => value === value.toLowerCase());
const timestamp = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const b64 = (min: number, max = min) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/).refine(value => {
  if (value.length < min || value.length > max) return false;
  try {
    unbase64(value);
    return true;
  } catch {
    return false;
  }
}, "Expected canonical base64url.");
const signature = b64(86);
export function boundedArray<T extends z.ZodType>(schema: T, max: number, min = 0) {
  return z.custom<unknown[]>(value => Array.isArray(value) && value.length >= min && value.length <= max)
    .pipe(z.array(schema));
}

export const certificate = z.strictObject({
  version: z.literal(1),
  userId: z.string().regex(/^[0-9a-f]{64}$/),
  handle,
  deviceId: uuid,
  devicePubKey: b64(43),
  prekeys: boundedArray(b64(43), 32, 32).refine(keys => new Set(keys).size === keys.length),
  signingPubKey: b64(122),
  keyVersion: z.number().int().min(1).max(0xffffffff),
  issuedAt: timestamp,
  expiresAt: timestamp,
  masterSignature: signature,
});
export type Certificate = z.infer<typeof certificate>;
export type CertificateBody = Omit<Certificate, "masterSignature">;

export const revocation = z.strictObject({
  handle,
  deviceId: uuid,
  keyVersion: z.number().int().min(1).max(0xffffffff),
  issuedAt: timestamp,
  masterSignature: signature,
});
export type Revocation = z.infer<typeof revocation>;

const header = z.strictObject({
  messageId: uuid,
  senderHandle: handle,
  senderDeviceId: uuid,
  recipientHandle: handle,
  timestamp,
});
const target = z.strictObject({ targetHandle: handle, targetDeviceId: uuid });
const envelope = target.extend({
  protocol: z.literal("olm-v2"),
  sessionId: b64(43),
  messageType: z.union([z.literal(0), z.literal(1)]),
  ciphertext: b64(23, Math.ceil((MAX_TEXT_BYTES + 320) * 4 / 3)),
  signature,
});
export const packet = header.extend(envelope.shape);
export type MessageHeader = z.infer<typeof header>;
export type Envelope = z.infer<typeof envelope>;
export type Packet = z.infer<typeof packet>;
export type EnvelopeTarget = z.infer<typeof target>;
export type PacketHeader = MessageHeader & EnvelopeTarget;

export const prekeyClaim = z.strictObject({
  sender: certificate,
  targetDeviceId: uuid,
  targetCertificateHash: z.string().regex(/^0x[0-9a-f]{64}$/),
  signature,
});

export const clientFrame = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("AUTH"), signature }),
  header.extend({ type: z.literal("MSG_SEND"), envelopes: boundedArray(envelope, MAX_DEVICES * 2 - 1, 1) }),
  z.strictObject({ type: z.literal("DELIVERED_ACK"), messageId: uuid, senderDeviceId: uuid }),
  z.strictObject({ type: z.literal("DEVICE_LOGOUT") }),
]);
export type ClientFrame = z.infer<typeof clientFrame>;
export type SendFrame = Extract<ClientFrame, { type: "MSG_SEND" }>;

export const serverFrame = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("CHALLENGE"), nonce: b64(43), expiresAt: timestamp }),
  z.strictObject({ type: z.literal("AUTH_OK") }),
  z.strictObject({ type: z.literal("MSG_ACCEPTED"), messageId: uuid }),
  z.strictObject({ type: z.literal("MSG_DELIVER"), packet, sender: certificate }),
  z.strictObject({ type: z.literal("DEVICE_REMOVED") }),
  z.strictObject({ type: z.literal("ERROR"), message: z.string().max(200), messageId: uuid.optional() }),
]);
export type ServerFrame = z.infer<typeof serverFrame>;

export const directory = z.strictObject({
  devices: boundedArray(certificate, MAX_DEVICES),
  revocations: boundedArray(revocation, 4096),
});
export type Directory = z.infer<typeof directory>;

export const publicConfig = z.strictObject({
  mode: z.enum(["local", "sepolia"]),
  chainId: z.union([z.literal(31337), z.literal(84532)]),
  registry: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
  rpcUrl: z.url(),
  rpcUrls: z.array(z.url()).length(3).optional(),
});
export type PublicConfig = z.infer<typeof publicConfig>;
