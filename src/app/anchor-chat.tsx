"use client";

import { Anchor, ArrowLeft, ArrowRight, KeyRound, LockKeyhole, LogOut, MessageSquare, Pencil, Radio, Send, Smartphone } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { Device } from "@/protocol/crypto";
import { scopeFor, utf8 } from "@/protocol/encoding";
import { MAX_TEXT_BYTES, normalizeHandle, now, type Certificate, type PublicConfig } from "@/protocol/wire";
import { getConfig } from "@/client/api";
import { enrollRecovery, listDevices, newRecoveryCode, recoverIdentity, removeOwnDevice, revokeLinkedDevice, signIn, signUp } from "@/client/identity";
import { confirmContact, contactVerification } from "@/client/contacts";
import { ChatSession, type Connection } from "@/client/session";
import { clearDevice, getLocalIdentity, readMessages, type Message } from "@/client/storage";

const statusLabel: Record<Connection, string> = {
  connecting: "Connecting", online: "Connected", offline: "Disconnected", removed: "Device inactive",
};
const messageClock = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const dateLabel = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const enrollmentLabel = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
const inactiveText = "This device is inactive. Sign out and authorize a new device with your passkey.";

function errorText(error: unknown) {
  if (error instanceof DOMException && error.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out. Try again when you’re ready.";
  if (error instanceof Error && error.name === "ZodError") return "The service returned an unexpected response. Try again.";
  if (error instanceof Error && error.name === "TimeoutError") return "The request timed out. Try again.";
  if (error instanceof Error) return error.message.split("\n")[0].slice(0, 200);
  return "Something went wrong. Try again.";
}

function Brand() {
  return <div className="brand"><span className="brand-mark"><Anchor size={19} strokeWidth={1.9} /></span><span>Anchor<span className="brand-chat"> Chat</span></span></div>;
}

function Avatar({ user }: { user: string }) {
  return <span aria-hidden="true" className="avatar">{user.slice(0, 2).toUpperCase()}</span>;
}

function SiteHeader({ config, connection }: { config: PublicConfig | null; connection?: Connection }) {
  return <header className="site-header">
    <Brand />
    <div className="header-status">
      {connection && <span className="connection" data-status={connection}><span />{statusLabel[connection]}</span>}
      {config && <span className="network"><Radio size={14} aria-hidden="true" />{config.mode === "local" ? "Local network" : "Base Sepolia"}</span>}
    </div>
  </header>;
}

type AuthMode = "signin" | "signup" | "devices" | "recover";

function Welcome({ config, initialError, loadError, loading, onDevice, onReload }: {
  config: PublicConfig | null;
  initialError: string;
  loadError: string;
  loading: boolean;
  onDevice: (device: Device) => void;
  onReload: () => void;
}) {
  const [mode, setMode] = useState<AuthMode>("signin");
  const [user, setUser] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [managed, setManaged] = useState<string>();
  const [pending, setPending] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [error, setError] = useState("");
  const title = mode === "signup" ? "Create your account" : mode === "devices" ? "Manage devices" :
    mode === "recover" ? "Recover account" : "Sign in";
  const switchMode = (value: AuthMode) => { setMode(value); setError(""); setManaged(undefined); setRecoveryCode(""); };

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!config || pending) return;
    setPending(true);
    setError("");
    try {
      const handle = normalizeHandle(user);
      if (mode === "devices") {
        await listDevices(config, handle, true);
        setManaged(handle);
      } else {
        const device = await (mode === "signup" ? signUp(config, handle, () => setRegistering(true)) :
          mode === "recover" ? recoverIdentity(config, handle, recoveryCode) : signIn(config, handle));
        setRecoveryCode("");
        onDevice(device);
      }
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setPending(false);
      setRegistering(false);
    }
  }

  return <div className="welcome-layout">
    <SiteHeader config={config} />
    <main className="welcome">
      <section className="welcome-side" aria-label="About Anchor Chat">
        <div className="anchor-illustration" aria-hidden="true">
          <span className="orbit orbit-outer" /><span className="orbit orbit-inner" />
          <div className="anchor-medallion"><Anchor size={54} strokeWidth={1.35} /></div>
        </div>
        <div className="welcome-copy">
          <h2>Private messaging<br /> with passkeys</h2>
          <p>Message by handle with end-to-end encryption. Your passkey lets you sign in on another device.</p>
        </div>
      </section>
      <section className="welcome-action" aria-label={title}>
        {managed && config ? <DevicePanel config={config} user={managed} onClose={() => switchMode("signin")} /> :
          <div className="auth-form">
            <span className="action-symbol"><KeyRound size={22} aria-hidden="true" /></span>
            <h1>{title}</h1>
            <p>{mode === "signup" ? "Choose the handle people will use to find you." : mode === "devices" ?
              "Verify your passkey to remove a linked device." : mode === "recover" ?
              "Use your saved recovery code to create a replacement passkey. This revokes all previous devices." :
              "Enter your handle and unlock your account with a passkey."}</p>
            <form onSubmit={submit}>
              <label htmlFor="auth-handle">Handle</label>
              <div className="handle-input"><span aria-hidden="true">@</span><input id="auth-handle" value={user}
                onChange={event => setUser(event.target.value)} autoComplete="username" autoCapitalize="none"
                spellCheck={false} placeholder="yourhandle" maxLength={25} required disabled={pending} /></div>
              {mode === "recover" && <>
                <label htmlFor="recovery-code">Recovery code</label>
                <div className="handle-input"><input id="recovery-code" type="password" value={recoveryCode}
                  onChange={event => setRecoveryCode(event.target.value)} autoComplete="off" spellCheck={false}
                  maxLength={60} required disabled={pending} /></div>
              </>}
              {(error || initialError || loadError) && <p className="notice error" role="alert">{error || initialError || loadError}</p>}
              {loadError ? <button className="button primary" type="button" onClick={onReload}>Retry connection <ArrowRight size={18} /></button> :
                <button className="button primary" disabled={pending || loading} type="submit">
                  {registering ? "Registering identity…" : pending ? "Waiting for passkey…" : loading ? "Connecting…" :
                    mode === "signup" ? "Create passkey" : mode === "devices" ? "Unlock devices" :
                      mode === "recover" ? "Create replacement passkey" : "Continue with passkey"}
                  <ArrowRight size={18} aria-hidden="true" />
                </button>}
            </form>
            {mode === "signin" && <p className="auth-recovery">Your synced passkey restores your account. A fresh sign-in starts with an empty message history.</p>}
            <div className="auth-links">
              <button type="button" onClick={() => switchMode(mode === "signin" ? "signup" : "signin")} disabled={pending}>
                {mode === "signin" ? "Create an account" : "Back to sign in"}
              </button>
              {mode === "signin" && <button type="button" onClick={() => switchMode("devices")} disabled={pending}>Manage devices</button>}
              {mode === "signin" && <button type="button" onClick={() => switchMode("recover")} disabled={pending}>Recover account</button>}
            </div>
          </div>}
      </section>
    </main>
  </div>;
}

function DevicePanel({ config, user, activeDevice, onClose }: {
  config: PublicConfig; user: string; activeDevice?: string; onClose: () => void;
}) {
  const [devices, setDevices] = useState<Certificate[]>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [recoveryCode, setRecoveryCode] = useState("");
  const [recoveryStatus, setRecoveryStatus] = useState("");
  useEffect(() => {
    let mounted = true;
    listDevices(config, user).then(data => { if (mounted) setDevices(data); })
      .catch(cause => { if (mounted) setError(errorText(cause)); });
    return () => { mounted = false; };
  }, [config, user, refresh]);

  async function revoke(id: string) {
    setBusy(id);
    setError("");
    try {
      await revokeLinkedDevice(config, user, id);
      setDevices(current => current?.filter(cert => cert.deviceId !== id));
      setRefresh(value => value + 1);
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusy("");
    }
  }

  async function configureRecovery() {
    setBusy("recovery");
    setError("");
    try {
      if (!recoveryCode) setRecoveryCode(await newRecoveryCode(config, user));
      else {
        await enrollRecovery(config, user, recoveryCode);
        setRecoveryCode("");
        setRecoveryStatus("Recovery code activated. Keep your saved copy private.");
      }
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusy("");
    }
  }

  return <section className="device-panel" aria-label="Linked devices">
    <button type="button" className="button text-button" onClick={onClose}><ArrowLeft size={17} /> Back</button>
    <h1>Linked devices</h1>
    <p className="muted">Manage devices authorized to receive messages for @{user}.</p>
    {error && <p className="notice error" role="alert">{error}</p>}
    {!devices && !error && <p role="status" className="muted">Loading devices…</p>}
    {devices?.length === 0 && <p className="muted">There are no active devices.</p>}
    <ul className="device-list">
      {devices?.toSorted((a, b) => a.issuedAt - b.issuedAt).map(cert => {
        const id = cert.deviceId.slice(0, 8);
        const current = cert.deviceId === activeDevice;
        return <li key={cert.deviceId}>
          <span className="device-symbol"><Smartphone size={18} aria-hidden="true" /></span>
          <div className="device-details">
            <strong>{current ? "This device" : "Linked device"}</strong>
            <span>ID <code>{id}</code> <span aria-hidden="true">·</span> Added {enrollmentLabel.format(cert.issuedAt * 1000)}</span>
          </div>
          {!current && <button type="button" className="button secondary compact" aria-label={busy === cert.deviceId ? `Verifying device ${id}` : `Revoke device ${id}`}
            disabled={!!busy} onClick={() => void revoke(cert.deviceId)}>
            {busy === cert.deviceId ? "Verifying…" : "Revoke"}
          </button>}
        </li>;
      })}
    </ul>
    <div className="security-details">
      <h2>Account recovery</h2>
      <p className="muted">Save a recovery code for use if you lose access to your synced passkey.</p>
      {recoveryCode && <><p>Save this code offline before activating it. It can replace your passkey once.</p>
        <code className="security-code">{recoveryCode}</code></>}
      {recoveryStatus && <p role="status">{recoveryStatus}</p>}
      {!recoveryStatus && <button type="button" className="button secondary" disabled={!!busy} onClick={() => void configureRecovery()}>
        {busy === "recovery" ? "Working…" : recoveryCode ? "I saved it. Activate recovery code" : "Generate recovery code"}
      </button>}
    </div>
  </section>;
}

function ContactVerification({ config, user, peer, onClose }: {
  config: PublicConfig; user: string; peer: string; onClose: () => void;
}) {
  const [identity, setIdentity] = useState<Awaited<ReturnType<typeof contactVerification>>>();
  const [image, setImage] = useState("");
  const [entered, setEntered] = useState("");
  const [matches, setMatches] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void contactVerification(config, user, peer).then(async result => {
      const qr = await import("qrcode");
      const png = await qr.toDataURL(result.qr, { width: 200, margin: 3 });
      if (active) { setIdentity(result); setImage(png); }
    }).catch(cause => { if (active) setError(errorText(cause)); });
    return () => { active = false; };
  }, [config, user, peer]);

  async function readImage(file: File) {
    setPending(true);
    setMatches(false);
    setError("");
    try {
      if (!identity || !["image/png", "image/jpeg"].includes(file.type) || file.size > 4_000_000) {
        throw new Error("Choose a PNG or JPEG under 4 MB.");
      }
      const source = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(new Error("Could not read that image."));
        reader.readAsDataURL(file);
      });
      const preview = new Image();
      preview.src = source;
      await preview.decode();
      if (preview.naturalWidth * preview.naturalHeight > 8_000_000) throw new Error("Choose a smaller image.");
      const { BrowserQRCodeReader } = await import("@zxing/browser");
      const recovered = await new BrowserQRCodeReader().decodeFromImageElement(preview);
      if (recovered.getText() !== identity.qr) throw new Error("That QR code does not match this contact.");
      setMatches(true);
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setPending(false);
    }
  }

  async function confirm() {
    if (!identity || (!matches && entered.replace(/\s/g, "") !== identity.safetyNumber.replace(/\s/g, ""))) return;
    setPending(true);
    setError("");
    try {
      await confirmContact(config, user, peer, identity.fingerprint);
      setIdentity({ ...identity, status: "verified" });
      setEntered("");
      setMatches(false);
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setPending(false);
    }
  }

  return <section className="security-details verification" aria-label="Contact verification">
    <div><h2>Verify @{peer}</h2><button type="button" className="button text-button" onClick={onClose}>Close</button></div>
    {identity?.status === "changed" && <p role="alert" className="notice error">This contact’s safety number changed. Confirm it before sending.</p>}
    {identity?.status === "verified" && <p role="status">Verified</p>}
    {error && <p role="alert" className="notice error">{error}</p>}
    {!identity && !error && <p role="status">Reading registry identities…</p>}
    {identity && <>
      <p className="muted">Compare this number with your contact over a separate channel, or upload the QR code they show you.</p>
      <code className="security-code" aria-label="Your safety number">{identity.safetyNumber}</code>
      {image && <img src={image} alt="Contact verification QR code" width={152} height={152} />}
      {identity.status !== "verified" && <>
        <label htmlFor="peer-safety-number">Contact’s safety number</label>
        <div className="handle-input"><input id="peer-safety-number" inputMode="numeric" autoComplete="off" value={entered}
          onChange={event => setEntered(event.target.value)} maxLength={96} disabled={pending} /></div>
        <label htmlFor="peer-qr">Contact’s QR image</label>
        <input id="peer-qr" type="file" accept="image/png,image/jpeg" disabled={pending}
          onChange={event => { const file = event.target.files?.[0]; if (file) void readImage(file); }} />
        {matches && <p role="status">The QR code matches.</p>}
        <button type="button" className="button secondary" disabled={pending || (!matches &&
          entered.replace(/\s/g, "") !== identity.safetyNumber.replace(/\s/g, ""))}
          onClick={() => void confirm()}>Confirm contact identity</button>
      </>}
    </>}
  </section>;
}

function Conversation({ config, user, peer, messages, connection, onBack, onSend }: {
  config: PublicConfig; user: string; peer: string; messages: Message[]; connection: Connection; onBack: () => void;
  onSend: (text: string) => Promise<void>;
}) {
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [verifyOpen, setVerifyOpen] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  const size = utf8(draft).length;
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [messages.length]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (pending || !text || size > MAX_TEXT_BYTES) return;
    setPending(true);
    setError("");
    try {
      await onSend(text);
      setDraft("");
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setPending(false);
    }
  }

  return <>
    <header className="conversation-header">
      <button type="button" className="button icon-button mobile-back" aria-label="Back to conversations" onClick={onBack}><ArrowLeft size={21} /></button>
      <Avatar user={peer} />
      <div><h1>@{peer}</h1><span><LockKeyhole size={13} aria-hidden="true" /> End-to-end encrypted</span></div>
      <button type="button" className="button secondary compact verify-contact" aria-expanded={verifyOpen}
        onClick={() => setVerifyOpen(value => !value)}>Verify contact</button>
    </header>
    {verifyOpen && <ContactVerification config={config} user={user} peer={peer} onClose={() => setVerifyOpen(false)} />}
    <div className="transcript" role="log" aria-label={`Conversation with @${peer}`}>
      {messages.length === 0 && <div className="transcript-empty"><LockKeyhole size={20} aria-hidden="true" /><p>Messages you exchange with @{peer} will appear here.</p></div>}
      {messages.map((item, index) => {
        const date = dateLabel.format(item.timestamp * 1000);
        const showDate = index === 0 || dateLabel.format(messages[index - 1].timestamp * 1000) !== date;
        return <div key={item.id} className="message-block">
          {showDate && <div className="date-divider">{date}</div>}
          <div className="message-row" data-outgoing={item.sender === user}>
            <div className="bubble"><p>{item.text}</p><time dateTime={new Date(item.timestamp * 1000).toISOString()}>{messageClock.format(item.timestamp * 1000)}</time></div>
          </div>
        </div>;
      })}
      <div ref={end} />
    </div>
    <form className="composer" onSubmit={submit}>
      {(error || size > MAX_TEXT_BYTES) && <p className="notice error" role="alert">{size > MAX_TEXT_BYTES ? "The message is too long. Keep it below 4,096 bytes." : error}</p>}
      <div className="composer-row">
        <textarea aria-label="Message" placeholder="Write a message…" rows={2} value={draft}
          readOnly={pending} onChange={event => setDraft(event.target.value)} />
        <button type="submit" className="button primary icon-button send-button" aria-label={pending ? "Sending message" : "Send message"}
          disabled={pending || connection !== "online" || !draft.trim() || size > MAX_TEXT_BYTES}><Send size={19} /></button>
      </div>
    </form>
  </>;
}

function Workspace({ config, device, onSignOut }: {
  config: PublicConfig; device: Device; onSignOut: (notice?: string) => void;
}) {
  const [connection, setConnection] = useState<Connection>("connecting");
  const [peer, setPeer] = useState<string>();
  const [view, setView] = useState<"list" | "chat" | "devices">("list");
  const [inviteOpen, setInviteOpen] = useState(false);
  const [invite, setInvite] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [messages, setMessages] = useState<Message[]>([]);
  const session = useRef<ChatSession>(null);
  const inviteInput = useRef<HTMLInputElement>(null);
  const user = device.cert.handle;
  useEffect(() => {
    const instance = new ChatSession(config, device, setConnection, message => {
      setMessages(current => current.some(item => item.id === message.id) ? current : [...current, message]);
    });
    session.current = instance;
    let active = true;
    void readMessages(device).then(saved => {
      if (active) setMessages(current => [...new Map([...saved, ...current].map(item => [item.id, item])).values()]);
    }).catch(cause => { if (active) setError(errorText(cause)); });
    instance.start();
    return () => { active = false; instance.stop(); session.current = null; };
  }, [config, device]);

  useEffect(() => { if (inviteOpen) inviteInput.current?.focus(); }, [inviteOpen]);

  const threads = useMemo(() => {
    const latest = new Map<string, Message>();
    for (const item of messages.toSorted((a, b) => b.timestamp - a.timestamp)) {
      if (!latest.has(item.peer)) latest.set(item.peer, item);
    }
    return [...latest.values()];
  }, [messages]);
  const conversation = useMemo(() => messages.filter(item => item.peer === peer).toSorted((a, b) => a.timestamp - b.timestamp), [messages, peer]);

  async function openHandle(event: FormEvent) {
    event.preventDefault();
    if (busy || !session.current) return;
    setBusy(true);
    setError("");
    try {
      const target = normalizeHandle(invite);
      if (target === user) throw new Error("Enter another person’s handle.");
      const directory = await session.current.lookup(target, true);
      if (!directory) throw new Error("That handle has no registered identity.");
      if (!directory.devices.length) throw new Error("That account has no verified active devices.");
      setPeer(target);
      setView("chat");
      setInviteOpen(false);
      setInvite("");
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setSigningOut(true);
    setError("");
    try {
      const removed = await removeOwnDevice(config, device.cert).then(() => true, () => false);
      if (removed) await session.current?.deactivate();
      await clearDevice(device.cert.deviceId);
      onSignOut(removed ? undefined : "Signed out locally. Revoke this device from a linked device to remove its registry authorization.");
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setSigningOut(false);
    }
  }

  return <div className="app-shell">
    <SiteHeader config={config} connection={connection} />
    <main className="workspace" data-view={view}>
      <aside className="inbox" aria-label="Conversations">
        <div className="inbox-heading">
          <h2>Messages</h2>
          <button type="button" className="button icon-button secondary" aria-label="New conversation" aria-expanded={inviteOpen}
            onClick={() => { setInviteOpen(value => !value); setError(""); }}><Pencil size={17} /></button>
        </div>
        {inviteOpen && <form className="invite-form" onSubmit={openHandle}>
          <label htmlFor="peer-handle">Recipient handle</label>
          <div><div className="handle-input"><span aria-hidden="true">@</span><input id="peer-handle" ref={inviteInput} value={invite}
            onChange={event => setInvite(event.target.value)} placeholder="handle" autoCapitalize="none" spellCheck={false} required maxLength={25} /></div>
            <button type="submit" className="button primary icon-button" disabled={busy} aria-label="Open conversation"><ArrowRight size={17} /></button></div>
        </form>}
        {error && <p className="notice error inbox-error" role="alert">{error}</p>}
        {connection === "removed" && view === "list" && <p className="notice error inbox-error" role="status">{inactiveText}</p>}
        <div className="thread-list">
          {threads.length === 0 && <p className="inbox-empty">Conversations will appear here.</p>}
          {threads.map(item => <button className="thread" type="button" key={item.peer} aria-current={item.peer === peer && view === "chat" ? "true" : undefined}
            onClick={() => { setPeer(item.peer); setView("chat"); }}>
            <Avatar user={item.peer} />
            <span><strong>@{item.peer}</strong><small>{item.sender === user ? `You: ${item.text}` : item.text}</small></span>
          </button>)}
        </div>
        <footer className="account">
          <Avatar user={user} />
          <span className="account-name"><strong>@{user}</strong><small>This device</small></span>
          <button type="button" className="button icon-button" aria-label="Linked devices" onClick={() => setView("devices")}><Smartphone size={18} /></button>
          <button type="button" className="button icon-button" aria-label="Sign out" disabled={signingOut} onClick={() => void logout()}><LogOut size={18} /></button>
        </footer>
      </aside>
      <section className="chat-pane" aria-label="Messages">
        {view === "devices" ? <DevicePanel config={config} user={user} activeDevice={device.cert.deviceId} onClose={() => setView(peer ? "chat" : "list")} /> :
          view === "chat" && peer ? <Conversation key={peer} config={config} user={user} peer={peer} messages={conversation} connection={connection}
            onBack={() => { setPeer(undefined); setView("list"); }} onSend={text => session.current!.send(peer, text)} /> :
            <div className="workspace-empty">
              <span className="empty-symbol"><MessageSquare size={28} aria-hidden="true" /></span>
              <h1>Start a conversation</h1>
              <p>Find someone by their Anchor handle.</p>
              <button type="button" className="button secondary" onClick={() => setInviteOpen(true)}><Pencil size={16} /> New conversation</button>
            </div>}
        {connection === "removed" && view !== "list" && <div className="notice error inactive-notice" role="status">{inactiveText}</div>}
      </section>
    </main>
  </div>;
}

export function AnchorChat() {
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [device, setDevice] = useState<Device | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [notice, setNotice] = useState("");
  const [attempt, setAttempt] = useState(0);
  const channel = useRef<BroadcastChannel>(null);

  useEffect(() => {
    let active = true;
    Promise.all([getConfig(), getLocalIdentity()]).then(([result, saved]) => {
      if (!active) return;
      setConfig(result);
      if (saved?.scope === scopeFor(result) && saved.device.cert.expiresAt > now()) setDevice(saved.device);
    }).catch(cause => { if (active) setLoadError(errorText(cause)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [attempt]);

  useEffect(() => {
    const tab = new BroadcastChannel("anchor-chat-session");
    channel.current = tab;
    tab.onmessage = event => {
      if (typeof event.data === "string") setDevice(current => current?.cert.deviceId === event.data ? null : current);
    };
    return () => { channel.current = null; tab.close(); };
  }, []);

  if (config && device) return <Workspace config={config} device={device} onSignOut={message => {
    channel.current?.postMessage(device.cert.deviceId);
    setNotice(message ?? "");
    setDevice(null);
  }} />;

  return <Welcome config={config} initialError={notice} loadError={loadError} loading={loading}
    onDevice={value => { setNotice(""); setDevice(value); }} onReload={() => {
      setLoadError(""); setLoading(true); setAttempt(value => value + 1);
    }} />;
}
