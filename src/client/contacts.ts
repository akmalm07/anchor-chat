import { bytesToHex } from "viem";
import { scopeFor, utf8 } from "@/protocol/encoding";
import { readIdentity } from "@/protocol/registry";
import type { PublicConfig } from "@/protocol/wire";
import { readContactPin, saveContactPin } from "./storage";

type Identity = { masterPubKey: string; keyVersion: number };

const pinKey = (config: PublicConfig, user: string, peer: string) => JSON.stringify([scopeFor(config), user, peer]);

export async function contactFingerprint(scope: string, first: { handle: string } & Identity, second: { handle: string } & Identity) {
  const identities = [first, second].sort((a, b) => a.handle < b.handle ? -1 : 1)
    .map(identity => [identity.handle, identity.keyVersion, identity.masterPubKey.toLowerCase()]);
  const bytes = utf8(JSON.stringify(["anchor-chat/contact-verification/v1", scope, identities]));
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function displayFingerprint(fingerprint: string) {
  const safetyNumber = BigInt(fingerprint).toString().padStart(78, "0");
  return {
    fingerprint, safetyNumber: safetyNumber.match(/.{6}/g)!.join(" "),
    qr: `anchor-chat/contact-verification/v1/${fingerprint.slice(2)}`,
  };
}

export async function contactVerification(config: PublicConfig, user: string, peer: string) {
  const [own, remote, pinned] = await Promise.all([
    readIdentity(config, user), readIdentity(config, peer), readContactPin(pinKey(config, user, peer)),
  ]);
  if (!own || !remote) throw new Error("Could not confirm both registry identities.");
  const fingerprint = await contactFingerprint(scopeFor(config), { handle: user, ...own }, { handle: peer, ...remote });
  return { ...displayFingerprint(fingerprint), status: pinned === fingerprint ? "verified" as const : pinned ? "changed" as const : "unverified" as const };
}

export async function confirmContact(config: PublicConfig, user: string, peer: string, expected: string) {
  const current = await contactVerification(config, user, peer);
  if (current.fingerprint !== expected) throw new Error("The registry identity changed again. Compare the new safety number.");
  await saveContactPin(pinKey(config, user, peer), current.fingerprint);
}

export async function assertContactUnchanged(config: PublicConfig, user: string, peer: string, own: Identity, remote: Identity) {
  const pinned = await readContactPin(pinKey(config, user, peer));
  if (pinned && pinned !== await contactFingerprint(scopeFor(config), { handle: user, ...own }, { handle: peer, ...remote })) {
    throw new Error("The contact safety number changed. Verify the new identity before sending.");
  }
}
