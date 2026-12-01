import { DurableObject } from "cloudflare:workers";
import { z } from "zod";
import { importDeviceSigner, importMaster, verify, verifyCertificate, verifyRevocation } from "../protocol/crypto";
import { base64, challengeBytes, handleHash, packetBytes, prekeyClaimBytes, scopeFor, utf8 } from "../protocol/encoding";
import { deviceEntry, isCommittedDevice } from "../protocol/device-list";
import { readAccount, readIdentity } from "../protocol/registry";
import {
  AUTH_TTL, CERT_TTL, MAX_DEVICES, MAX_FRAME_BYTES, QUEUE_TTL, certificate, clientFrame, handle, now, packet,
  prekeyClaim, revocation, uuid, type Certificate, type Packet, type SendFrame, type ServerFrame,
} from "../protocol/wire";
import { configuration, errorResponse, HttpError, json, parseBody, readJson, type Env } from "./environment";

type Attachment = {
  handle: string;
  deviceId: string;
  expiresAt: number;
  nonce: string | null;
};

const delivery = z.strictObject({ packets: z.array(packet).min(1).max(MAX_DEVICES), sender: certificate });
const MAX_QUEUE = 750;
const MAX_RECEIPTS = 15_000;
const MAX_AUTH_SOCKETS = 4;
const MAX_SOCKETS = 48;
const MAX_REVOCATIONS = 4096;
const SEND_CLOCK_SKEW = 300;
const RECEIPT_TTL = 2 * SEND_CLOCK_SKEW + 1;

export class UserMailboxDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY, version INTEGER NOT NULL, expires INTEGER NOT NULL, cert TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS revoked (
        id TEXT PRIMARY KEY, version INTEGER NOT NULL, command TEXT, expires INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS queue (
        target TEXT NOT NULL, sender TEXT NOT NULL, message TEXT NOT NULL,
        expires INTEGER NOT NULL, payload TEXT, PRIMARY KEY (target, sender, message)
      );
      CREATE INDEX IF NOT EXISTS queue_expiry ON queue(expires);
      CREATE INDEX IF NOT EXISTS queue_payload ON queue(target) WHERE payload IS NOT NULL;
      CREATE TABLE IF NOT EXISTS prekey_claims (
        target TEXT NOT NULL, sender TEXT NOT NULL, key_index INTEGER NOT NULL,
        PRIMARY KEY (target, sender), UNIQUE (target, key_index)
      );
    `);
    if (!this.sql.exec<{ name: string }>("PRAGMA table_info(revoked)").toArray().some(column => column.name === "expires")) {
      this.ctx.storage.transactionSync(() => {
        this.sql.exec("ALTER TABLE revoked ADD COLUMN expires INTEGER NOT NULL DEFAULT 0");
        this.sql.exec("UPDATE revoked SET expires = COALESCE(json_extract(command, '$.issuedAt'), ?) + ?", now(), CERT_TTL + 60);
      });
    }
  }

  private get sql() { return this.ctx.storage.sql; }

  private get config() { return configuration(this.env); }

  private storedDevice(deviceId: string) {
    const row = this.sql.exec<{ cert: string }>(
      "SELECT cert FROM devices WHERE id = ? AND expires > ?", deviceId, now(),
    ).toArray()[0];
    return row ? certificate.parse(JSON.parse(row.cert)) : null;
  }

  private currentDevices() {
    return this.sql.exec<{ cert: string }>("SELECT cert FROM devices WHERE expires > ? ORDER BY id", now())
      .toArray().map(row => certificate.parse(JSON.parse(row.cert)));
  }

  private removeDevice(id: string) {
    this.sql.exec("DELETE FROM devices WHERE id = ?", id);
    this.sql.exec("DELETE FROM prekey_claims WHERE target = ?", id);
    this.sql.exec("DELETE FROM queue WHERE target = ?", id);
    for (const socket of this.ctx.getWebSockets(id)) this.close(socket, 4403, "Device is no longer active.");
  }

  private send(socket: WebSocket, event: ServerFrame) {
    if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(event));
  }

  private close(socket: WebSocket, code: number, reason: string) {
    if (socket.readyState === WebSocket.OPEN) socket.close(code, reason);
  }

  async fetch(request: Request): Promise<Response> {
    const [, route, first, second, third, fourth] = new URL(request.url).pathname.split("/");
    try {
      if (route === "deliver" && request.method === "POST" && handle.safeParse(first).success) {
        const bundle = parseBody(delivery.safeParse(await readJson(request, MAX_FRAME_BYTES)));
        await this.enqueue(first, bundle);
        return json({ ok: true });
      }
      if (route !== "api" || first !== "users" || !handle.safeParse(second).success) throw new HttpError(404, "Unknown mailbox.");
      if (third === "devices" && !fourth) {
        if (request.method === "GET") {
          const revocations = this.sql.exec<{ command: string }>(
            "SELECT command FROM revoked WHERE command IS NOT NULL AND expires > ?", now(),
          )
            .toArray().map(row => revocation.parse(JSON.parse(row.command)));
          return json({ devices: this.currentDevices(), revocations });
        }
        if (request.method === "POST") return await this.addDevice(second, request);
      }
      if (third === "revoke" && !fourth && request.method === "POST") return await this.revokeDevice(second, request);
      if (third === "prekey" && !fourth && request.method === "POST") return await this.claimPrekey(second, request);
      if (third === "socket" && request.method === "GET" && uuid.safeParse(fourth).success &&
          request.headers.get("Upgrade")?.toLowerCase() === "websocket") return await this.upgrade(second, fourth);
      throw new HttpError(404, "Unknown mailbox operation.");
    } catch (error) {
      return errorResponse(error);
    }
  }

  private async claimPrekey(user: string, request: Request) {
    const { sender, targetDeviceId, targetCertificateHash, signature } = parseBody(prekeyClaim.safeParse(await readJson(request)));
    const config = this.config;
    const scope = scopeFor(config);
    const target = this.storedDevice(targetDeviceId);
    if (!target || targetCertificateHash !== deviceEntry(config, target).certificateHash) throw new HttpError(404, "The target device is unavailable.");
    const senderHash = deviceEntry(config, sender).certificateHash;
    const claimId = `cert:${senderHash}`;
    const sourceRead = readAccount(config, sender.handle);
    const [source, recipient] = await Promise.all([sourceRead, sender.handle === user ? sourceRead : readAccount(config, user)]);
    if (!source || !recipient || !isCommittedDevice(config, source.list.entries, sender, now()) ||
        !isCommittedDevice(config, recipient.list.entries, target, now()) ||
        !await verifyCertificate(scope, sender, await importMaster(source.masterPubKey), sender.handle, source.keyVersion) ||
        !await verify(await importDeviceSigner(sender.signingPubKey), signature,
          prekeyClaimBytes(scope, senderHash, targetCertificateHash))) {
      throw new HttpError(403, "The prekey claim is unauthorized.");
    }
    const current = this.storedDevice(targetDeviceId);
    if (!current || targetCertificateHash !== deviceEntry(config, current).certificateHash) throw new HttpError(404, "The target device is unavailable.");
    const index = this.ctx.storage.transactionSync(() => {
      const claimed = this.sql.exec<{ key_index: number }>(
        "SELECT key_index FROM prekey_claims WHERE target = ? AND sender = ?", targetDeviceId, claimId,
      ).toArray()[0];
      if (claimed) return claimed.key_index;
      const used = new Set(this.sql.exec<{ key_index: number }>(
        "SELECT key_index FROM prekey_claims WHERE target = ?", targetDeviceId,
      ).toArray().map(entry => entry.key_index));
      const available = target.prekeys.findIndex((_key, i) => !used.has(i));
      if (available < 0) throw new HttpError(409, "This device needs fresh encryption keys. Ask its owner to sign in again.");
      this.sql.exec("INSERT INTO prekey_claims VALUES (?, ?, ?)", targetDeviceId, claimId, available);
      return available;
    });
    return json({ key: target.prekeys[index] });
  }

  private async addDevice(user: string, request: Request) {
    const cert = parseBody(certificate.safeParse(await readJson(request)));
    const identity = await readIdentity(this.config, user);
    if (!identity || !await verifyCertificate(
      scopeFor(this.config), cert, await importMaster(identity.masterPubKey), user, identity.keyVersion,
    )) throw new HttpError(401, "Device certificate does not match the on-chain identity.");

    const version = this.sql.exec<{ version: number | null }>(
      "SELECT MAX(version) version FROM (SELECT version FROM devices UNION ALL SELECT version FROM revoked WHERE expires > ?)", now(),
    ).one().version;
    if (version !== null && version > cert.keyVersion) throw new HttpError(409, "Identity key version has changed.");
    if (this.sql.exec("SELECT id FROM revoked WHERE id = ? AND expires > ?", cert.deviceId, now()).toArray().length) {
      throw new HttpError(409, "This device has been removed.");
    }
    const existing = this.storedDevice(cert.deviceId);
    if (existing) {
      if (existing.masterSignature !== cert.masterSignature) throw new HttpError(409, "This device ID is already in use.");
      return json({ ok: true });
    }
    for (const { id } of this.sql.exec<{ id: string }>("SELECT id FROM devices WHERE version < ? OR expires <= ?", cert.keyVersion, now()).toArray()) {
      this.removeDevice(id);
    }
    if (this.currentDevices().length >= MAX_DEVICES) throw new HttpError(409, "Remove a device before adding another.");
    this.sql.exec("INSERT INTO devices VALUES (?, ?, ?, ?)", cert.deviceId, cert.keyVersion, cert.expiresAt, JSON.stringify(cert));
    await this.scheduleAlarm();
    return json({ ok: true }, 201);
  }

  private async revokeDevice(user: string, request: Request) {
    const command = parseBody(revocation.safeParse(await readJson(request)));
    const identity = await readIdentity(this.config, user);
    if (!identity || command.issuedAt < now() - 300 || !await verifyRevocation(
      scopeFor(this.config), command, await importMaster(identity.masterPubKey), user, identity.keyVersion,
    )) throw new HttpError(401, "The revocation signature is invalid or expired.");

    this.recordRevocation(command.deviceId, command.keyVersion, JSON.stringify(command), command.issuedAt + CERT_TTL + 60);
    this.removeDevice(command.deviceId);
    await this.scheduleAlarm();
    return json({ ok: true });
  }

  private recordRevocation(device: string, version: number, command: string | null, expires: number) {
    this.sql.exec("DELETE FROM revoked WHERE expires <= ?", now());
    const previous = this.sql.exec("SELECT id FROM revoked WHERE id = ?", device).toArray().length;
    if (!previous && this.sql.exec<{ size: number }>("SELECT COUNT(*) size FROM revoked").one().size >= MAX_REVOCATIONS) {
      throw new HttpError(409, "The device revocation limit has been reached.");
    }
    this.sql.exec(
      `INSERT INTO revoked (id, version, command, expires) VALUES (?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET command = COALESCE(excluded.command, revoked.command),
          version = MAX(excluded.version, revoked.version), expires = MAX(excluded.expires, revoked.expires)`,
      device, version, command, expires,
    );
  }

  private async upgrade(user: string, deviceId: string) {
    const cert = this.storedDevice(deviceId);
    if (!cert || cert.handle !== user) throw new HttpError(404, "Register this device to connect.");
    if (this.ctx.getWebSockets().length >= MAX_SOCKETS) {
      throw new HttpError(429, "Too many mailbox connections.");
    }
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [deviceId]);
    const attachment = {
      handle: user, deviceId, expiresAt: now() + AUTH_TTL, nonce: base64(crypto.getRandomValues(new Uint8Array(32))),
    };
    server.serializeAttachment(attachment satisfies Attachment);
    this.send(server, { type: "CHALLENGE", nonce: attachment.nonce, expiresAt: attachment.expiresAt });
    await this.scheduleAlarm();
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(socket: WebSocket, data: string | ArrayBuffer) {
    const state = socket.deserializeAttachment() as Attachment;
    if (!state || state.expiresAt <= now()) {
      this.close(socket, 4401, "Connection expired.");
      return;
    }
    let frame;
    try {
      if (typeof data !== "string" || data.length > MAX_FRAME_BYTES || utf8(data).byteLength > MAX_FRAME_BYTES) throw new Error();
      frame = clientFrame.parse(JSON.parse(data));
    } catch {
      this.close(socket, 4400, "Invalid message.");
      return;
    }
    try {
      const cert = this.storedDevice(state.deviceId);
      if (!cert) {
        this.close(socket, 4403, "Device is no longer active.");
        return;
      }
      if (state.nonce) {
        if (frame.type !== "AUTH" || !await verify(
          await importDeviceSigner(cert.signingPubKey), frame.signature,
          challengeBytes(scopeFor(this.config), state.handle, state.deviceId, state.nonce, state.expiresAt),
        )) {
          this.close(socket, 4401, "Device authentication failed.");
          return;
        }
        const latest = socket.deserializeAttachment() as Attachment;
        if (!latest.nonce || latest.expiresAt <= now() || !this.storedDevice(state.deviceId)) {
          this.close(socket, 4401, "Device authentication expired.");
          return;
        }
        const active = this.ctx.getWebSockets(state.deviceId).filter(connection =>
          connection !== socket && (connection.deserializeAttachment() as Attachment | null)?.nonce === null,
        );
        if (active.length >= MAX_AUTH_SOCKETS) {
          this.close(socket, 4429, "Too many tabs for this device.");
          return;
        }
        socket.serializeAttachment({ ...state, nonce: null, expiresAt: cert.expiresAt } satisfies Attachment);
        this.send(socket, { type: "AUTH_OK" });
        for (const row of this.sql.exec<{ payload: string }>(
          "SELECT payload FROM queue WHERE target = ? AND payload IS NOT NULL AND expires > ?", state.deviceId, now(),
        )) this.send(socket, JSON.parse(row.payload) as ServerFrame);
        return;
      }
      if (frame.type === "MSG_SEND") {
        if (!(await this.env.API_LIMIT.limit({ key: `send:${state.handle}` })).success) {
          throw new HttpError(429, "Too many messages. Try again shortly.");
        }
        await this.forward(cert, frame);
        this.send(socket, { type: "MSG_ACCEPTED", messageId: frame.messageId });
      }
      if (frame.type === "DELIVERED_ACK") {
        this.sql.exec(
          "UPDATE queue SET payload = NULL, expires = MIN(expires, ?) WHERE target = ? AND sender = ? AND message = ?",
          now() + RECEIPT_TTL, state.deviceId, frame.senderDeviceId, frame.messageId,
        );
        await this.scheduleAlarm();
      }
      if (frame.type === "DEVICE_LOGOUT") {
        this.recordRevocation(state.deviceId, cert.keyVersion, null, cert.expiresAt);
        this.send(socket, { type: "DEVICE_REMOVED" });
        this.removeDevice(state.deviceId);
        await this.scheduleAlarm();
      }
    } catch (error) {
      this.send(socket, {
        type: "ERROR",
        message: error instanceof HttpError ? error.message : "The relay could not complete the request.",
        ...(frame.type === "MSG_SEND" ? { messageId: frame.messageId } : {}),
      });
    }
  }

  private async forward(cert: Certificate, frame: SendFrame) {
    const { type: _type, envelopes, ...header } = frame;
    if (frame.senderHandle !== cert.handle || frame.senderDeviceId !== cert.deviceId ||
        frame.recipientHandle === cert.handle || Math.abs(frame.timestamp - now()) > SEND_CLOCK_SKEW) {
      throw new HttpError(400, "Message sender, recipient, or timestamp is invalid.");
    }
    const packets: Packet[] = envelopes.map(envelope => ({ ...header, ...envelope }));
    const peerPackets = packets.filter(item => item.targetHandle === frame.recipientHandle);
    const ownPackets = packets.filter(item => item.targetHandle === cert.handle && item.targetDeviceId !== cert.deviceId);
    const unique = new Set(packets.map(item => `${item.targetHandle}:${item.targetDeviceId}`));
    if (!peerPackets.length || peerPackets.length + ownPackets.length !== packets.length || unique.size !== packets.length) {
      throw new HttpError(400, "Invalid message targets.");
    }
    const scope = scopeFor(this.config);
    const signer = await importDeviceSigner(cert.signingPubKey);
    for (const item of packets) {
      if (!await verify(signer, item.signature, packetBytes(scope, item))) throw new HttpError(401, "Invalid message signature.");
    }
    if (!this.storedDevice(cert.deviceId)) throw new HttpError(403, "Device is no longer active.");
    const remote = this.env.MAILBOX.getByName(`${scopeFor(this.config)}:${handleHash(frame.recipientHandle)}`);
    const response = await remote.fetch(`https://mailbox.internal/deliver/${frame.recipientHandle}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ packets: peerPackets, sender: cert }),
    });
    if (!response.ok) {
      if (response.status === 409) throw new HttpError(409, "The recipient’s devices changed or their mailbox is full. Refresh and try again.");
      throw new HttpError(503, "Could not queue the message for the recipient.");
    }
    // Recipient delivery determines acceptance. Linked-device copies are best effort.
    if (ownPackets.length && this.storedDevice(cert.deviceId)) {
      try { await this.enqueue(cert.handle, { packets: ownPackets, sender: cert }); }
      catch { /* The recipient has already accepted the message. */ }
    }
  }

  private async enqueue(user: string, bundle: z.infer<typeof delivery>) {
    const time = now();
    const messages: { target: string; event: ServerFrame }[] = [];
    this.ctx.storage.transactionSync(() => {
      this.sql.exec("DELETE FROM queue WHERE expires <= ?", time);
      for (const item of bundle.packets) {
        if (item.targetHandle !== user || !this.storedDevice(item.targetDeviceId)) continue;
        const tombstone = this.sql.exec(
          "SELECT target FROM queue WHERE target = ? AND sender = ? AND message = ?",
          item.targetDeviceId, item.senderDeviceId, item.messageId,
        ).toArray().length;
        if (tombstone) continue;
        if (this.sql.exec<{ size: number }>("SELECT COUNT(*) size FROM queue WHERE payload IS NOT NULL").one().size >= MAX_QUEUE ||
            this.sql.exec<{ size: number }>("SELECT COUNT(*) size FROM queue").one().size >= MAX_RECEIPTS) {
          throw new HttpError(409, "Mailbox is full.");
        }
        const event: ServerFrame = { type: "MSG_DELIVER", packet: item, sender: bundle.sender };
        this.sql.exec("INSERT INTO queue VALUES (?, ?, ?, ?, ?)",
          item.targetDeviceId, item.senderDeviceId, item.messageId, time + QUEUE_TTL, JSON.stringify(event),
        );
        messages.push({ target: item.targetDeviceId, event });
      }
      if (!bundle.packets.some(item => item.targetHandle === user && this.storedDevice(item.targetDeviceId))) {
        throw new HttpError(409, "There are no active recipient devices.");
      }
    });
    for (const { target, event } of messages) {
      for (const socket of this.ctx.getWebSockets(target)) {
        const state = socket.deserializeAttachment() as Attachment | null;
        if (state?.nonce === null && state.expiresAt > time) this.send(socket, event);
      }
    }
    await this.scheduleAlarm();
  }

  private async scheduleAlarm() {
    await this.ctx.blockConcurrencyWhile(async () => {
      const { expiry } = this.sql.exec<{ expiry: number | null }>(
        "SELECT MIN(expires) expiry FROM (SELECT expires FROM queue UNION ALL SELECT expires FROM devices UNION ALL SELECT expires FROM revoked)",
      ).one();
      const pending = this.ctx.getWebSockets().flatMap(socket => {
        const state = socket.deserializeAttachment() as Attachment | null;
        return state?.nonce && socket.readyState === WebSocket.OPEN ? [state.expiresAt] : [];
      });
      const next = Math.min(expiry ?? Infinity, ...pending);
      if (Number.isFinite(next)) await this.ctx.storage.setAlarm(Math.max(Date.now() + 100, next * 1000));
    });
  }

  async alarm() {
    const time = now();
    this.sql.exec("DELETE FROM queue WHERE expires <= ?", time);
    this.sql.exec("DELETE FROM revoked WHERE expires <= ?", time);
    for (const { id } of this.sql.exec<{ id: string }>("SELECT id FROM devices WHERE expires <= ?", time).toArray()) this.removeDevice(id);
    for (const socket of this.ctx.getWebSockets()) {
      const state = socket.deserializeAttachment() as Attachment | null;
      if (state && state.expiresAt <= time) this.close(socket, 4401, "Connection expired.");
    }
    await this.scheduleAlarm();
  }
}
