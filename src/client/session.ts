import { sign, type Device } from "@/protocol/crypto";
import { challengeBytes, scopeFor } from "@/protocol/encoding";
import { readAccount } from "@/protocol/registry";
import { isCommittedDevice } from "@/protocol/device-list";
import { parseJsonFrame } from "@/protocol/json";
import {
  MAX_MAILBOX_MESSAGES, QUEUE_TTL, now, serverFrame, type ClientFrame, type Packet, type PublicConfig, type ServerFrame,
} from "@/protocol/wire";
import { verifiedDirectory, verifyCommittedCertificate } from "./api";
import { saveMessage, type Message } from "./storage";
import { encryptForDevice, receiveOlm } from "./olm";
import { assertContactUnchanged } from "./contacts";

export type Connection = "connecting" | "online" | "offline" | "removed";

type Directory = Awaited<ReturnType<typeof verifiedDirectory>>;
type Pending = { resolve: () => void; reject: (error: Error) => void; timer: ReturnType<typeof setTimeout> };
type Draft = { user: string; text: string; id: string; time: number };

export class ChatSession {
  private socket: WebSocket | null = null;
  private retry: ReturnType<typeof setTimeout> | undefined;
  private handshake: ReturnType<typeof setTimeout> | undefined;
  private desired = false;
  private connection: Connection = "connecting";
  private pending = new Map<string, Pending>();
  private logout: ((confirmed: boolean) => void) | undefined;
  private recent: Draft | undefined;
  private directories = new Map<string, { expires: number; lookup: Promise<Directory> }>();
  private incoming = Promise.resolve();
  private incomingCount = 0;
  private readonly scope: string;

  constructor(
    private readonly config: PublicConfig,
    private readonly device: Device,
    private readonly onConnection: (value: Connection) => void,
    private readonly onMessage: (value: Message) => void,
  ) {
    this.scope = scopeFor(config);
  }

  start() {
    this.desired = true;
    this.connect();
  }

  stop() {
    this.desired = false;
    clearTimeout(this.retry);
    clearTimeout(this.handshake);
    this.rejectPending();
    this.logout?.(false);
    this.socket?.close();
    this.socket = null;
  }

  private status(value: Connection) {
    this.connection = value;
    this.onConnection(value);
  }

  private connect() {
    if (!this.desired) return;
    const cert = this.device.cert;
    if (cert.expiresAt <= now()) {
      this.status("removed");
      return;
    }
    this.status("connecting");
    const url = new URL(`/api/users/${cert.handle}/socket/${cert.deviceId}`, location.origin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(url);
    this.socket = socket;
    this.handshake = setTimeout(() => socket.close(), 8_000);
    socket.onmessage = event => {
      if (socket !== this.socket) return;
      try {
        const frame = serverFrame.parse(parseJsonFrame(event.data));
        if (frame.type === "MSG_DELIVER") {
          if (this.incomingCount >= MAX_MAILBOX_MESSAGES) {
            socket.close();
            return;
          }
          this.incomingCount++;
          this.incoming = this.incoming.then(() => this.receive(socket, frame)).catch(() => {
            if (socket === this.socket) socket.close();
          }).finally(() => {
            this.incomingCount--;
          });
        } else {
          void this.handle(socket, frame).catch(() => socket.close());
        }
      } catch {
        socket.close();
      }
    };
    socket.onclose = event => {
      if (socket !== this.socket) return;
      clearTimeout(this.handshake);
      this.socket = null;
      this.rejectPending();
      this.logout?.(false);
      if (!this.desired) return;
      this.status("offline");
      this.retry = setTimeout(() => void this.reconnect(), event.code === 4429 ? 5_000 : 2_500);
    };
  }

  private async reconnect() {
    if (!this.desired) return;
    try {
      const cert = this.device.cert;
      if (!await verifyCommittedCertificate(this.config, cert, await readAccount(this.config, cert.handle))) {
        if (this.desired) this.status("removed");
        return;
      }
    } catch {
      // A temporarily unreachable directory does not delete the local device.
    }
    this.connect();
  }

  private async handle(socket: WebSocket, frame: ServerFrame) {
    if (frame.type === "CHALLENGE") {
      if (this.connection !== "connecting" || frame.expiresAt <= now() || frame.expiresAt > now() + 60) {
        throw new Error("The relay challenge has expired.");
      }
      const { handle, deviceId } = this.device.cert;
      const signature = await sign(this.device.signing, challengeBytes(this.scope, handle, deviceId, frame.nonce, frame.expiresAt));
      if (socket === this.socket) this.write({ type: "AUTH", signature });
    }
    if (frame.type === "AUTH_OK") {
      clearTimeout(this.handshake);
      this.status("online");
    }
    if (frame.type === "MSG_ACCEPTED" || frame.type === "ERROR") {
      const item = frame.messageId && this.pending.get(frame.messageId);
      if (item && frame.messageId) {
        clearTimeout(item.timer);
        this.pending.delete(frame.messageId);
        if (frame.type === "MSG_ACCEPTED") item.resolve();
        else item.reject(new Error(frame.message));
      }
    }
    if (frame.type === "DEVICE_REMOVED") this.logout?.(true);
  }

  async lookup(user: string, refresh = false) {
    const cached = this.directories.get(user);
    if (!refresh && cached && cached.expires > now()) return cached.lookup;
    if (this.directories.size >= 64) this.directories.delete(this.directories.keys().next().value!);
    const lookup = verifiedDirectory(this.config, user).catch(error => {
      if (this.directories.get(user)?.lookup === lookup) this.directories.delete(user);
      throw error;
    });
    this.directories.set(user, { expires: now() + 8, lookup });
    return lookup;
  }

  private async receive(socket: WebSocket, frame: Extract<ServerFrame, { type: "MSG_DELIVER" }>) {
    if (socket !== this.socket || !this.desired) return;
    const { sender, packet } = frame;
    if (packet.timestamp > now() + 300 || packet.timestamp < now() - QUEUE_TTL - 300) return;
    const own = this.device.cert;
    if (packet.senderHandle !== sender.handle || packet.senderDeviceId !== sender.deviceId ||
        packet.targetHandle !== own.handle || packet.targetDeviceId !== own.deviceId) return;
    const ownRead = readAccount(this.config, own.handle);
    const [remote, local] = await Promise.all([
      sender.handle === own.handle ? ownRead : readAccount(this.config, sender.handle), ownRead,
    ]);
    const [senderAllowed, receiverAllowed] = await Promise.all([
      verifyCommittedCertificate(this.config, sender, remote), verifyCommittedCertificate(this.config, own, local),
    ]);
    if (!senderAllowed || !receiverAllowed || !remote || !local || socket !== this.socket || !this.desired) return;
    if (sender.handle !== own.handle) {
      try { await assertContactUnchanged(this.config, own.handle, sender.handle, local, remote); }
      catch { return; }
    }
    let message: Message | null;
    try {
      message = await receiveOlm(this.config, packet, this.device, sender);
    } catch {
      return;
    }
    if (socket === this.socket && this.desired) {
      if (message) this.onMessage(message);
      this.write({ type: "DELIVERED_ACK", messageId: packet.messageId, senderDeviceId: packet.senderDeviceId });
    }
  }

  private toMessage(packet: Pick<Packet, "messageId" | "senderHandle" | "recipientHandle" | "timestamp">, text: string): Message {
    return {
      id: `${packet.senderHandle}:${packet.messageId}`,
      peer: packet.senderHandle === this.device.cert.handle ? packet.recipientHandle : packet.senderHandle,
      sender: packet.senderHandle, timestamp: packet.timestamp, text,
    };
  }

  async send(user: string, text: string) {
    if (this.connection !== "online") throw new Error("Wait for the relay to reconnect before sending.");
    const own = this.device.cert;
    if (user === own.handle) throw new Error("Choose another handle to start a conversation.");
    const [recipient, account] = await Promise.all([this.lookup(user, true), this.lookup(own.handle, true)]);
    if (!recipient) throw new Error("The recipient identity is unavailable.");
    if (!account || account.revoked.has(own.deviceId) || !isCommittedDevice(this.config, account.identity.list.entries, own, now())) {
      throw new Error("This device is no longer active.");
    }
    await assertContactUnchanged(this.config, own.handle, user, account.identity, recipient.identity);
    if (!recipient.devices.length) throw new Error("The recipient has no verified active devices.");

    if (!this.recent || this.recent.user !== user || this.recent.text !== text || this.recent.time < now() - 240) {
      this.recent = { user, text, id: crypto.randomUUID(), time: now() };
    }
    const header = {
      messageId: this.recent.id, timestamp: this.recent.time, recipientHandle: user,
      senderHandle: own.handle, senderDeviceId: own.deviceId,
    };
    const targets = [...recipient.devices, ...account.devices.filter(cert => cert.deviceId !== own.deviceId)];
    const envelopes = await Promise.all(targets.map(target => encryptForDevice(this.config, {
      ...header, targetHandle: target.handle, targetDeviceId: target.deviceId,
    }, this.device, target, text)));
    const [currentRecipient, currentAccount] = await Promise.all([
      readAccount(this.config, user), readAccount(this.config, own.handle),
    ]);
    if (currentRecipient?.keyVersion !== recipient.identity.keyVersion ||
      currentRecipient.list.commitment !== recipient.identity.list.commitment ||
      currentAccount?.keyVersion !== account.identity.keyVersion ||
      currentAccount.list.commitment !== account.identity.list.commitment) {
      throw new Error("Device authorization changed while preparing the message. Try sending again.");
    }
    await this.waitForAcceptance(header.messageId, { type: "MSG_SEND", ...header, envelopes });
    const message = this.toMessage(header, text);
    await saveMessage(this.device, message);
    this.recent = undefined;
    if (this.desired) this.onMessage(message);
  }

  private async waitForAcceptance(id: string, frame: ClientFrame) {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("The relay timed out. Try sending again."));
      }, 12_000);
      this.pending.set(id, { resolve, reject, timer });
      try { this.write(frame); } catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(error);
      }
    });
  }

  private write(frame: ClientFrame) {
    if (this.socket?.readyState !== WebSocket.OPEN) throw new Error("The relay is disconnected.");
    this.socket.send(JSON.stringify(frame));
  }

  private rejectPending() {
    for (const item of this.pending.values()) {
      clearTimeout(item.timer);
      item.reject(new Error("The relay disconnected. Try sending again when it reconnects."));
    }
    this.pending.clear();
  }

  async deactivate() {
    if (this.connection !== "online") return false;
    return new Promise<boolean>(resolve => {
      const timer = setTimeout(() => this.logout?.(false), 1_500);
      this.logout = result => {
        clearTimeout(timer);
        this.logout = undefined;
        resolve(result);
      };
      try { this.write({ type: "DEVICE_LOGOUT" }); } catch { this.logout(false); }
    });
  }
}
