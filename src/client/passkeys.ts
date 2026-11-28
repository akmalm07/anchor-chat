import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "viem";
import { base64, handleHash, utf8 } from "@/protocol/encoding";
import { rawPublicKeyHex, type MasterIdentity } from "@/protocol/crypto";

const prfInput = utf8("e2ee-chat-master-seed-v1");
const extension = { prf: { eval: { first: prfInput } } };
const curve = { name: "ECDSA", namedCurve: "P-256" };
const promptTimeout = 90_000;

type PrfResult = { enabled?: boolean; results?: { first: ArrayBuffer } };

function prfResult(credential: PublicKeyCredential): PrfResult | undefined {
  return (credential.getClientExtensionResults() as AuthenticationExtensionsClientOutputs & { prf?: PrfResult }).prf;
}

function requireWebAuthn() {
  if (!globalThis.isSecureContext || !globalThis.PublicKeyCredential || !navigator.credentials) {
    throw new Error("Passkeys require a supported browser and an HTTPS or localhost address.");
  }
}

export async function readPasskeySeed(user: string, credentialId?: ArrayBuffer): Promise<Uint8Array<ArrayBuffer>> {
  requireWebAuthn();
  const options: PublicKeyCredentialRequestOptions = {
    rpId: location.hostname,
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    userVerification: "required",
    timeout: promptTimeout,
    extensions: extension as AuthenticationExtensionsClientInputs,
  };
  if (credentialId) options.allowCredentials = [{ id: credentialId, type: "public-key" }];
  const assertion = await navigator.credentials.get({ publicKey: options });
  if (!(assertion instanceof PublicKeyCredential) || !(assertion.response instanceof AuthenticatorAssertionResponse)) {
    throw new Error("Passkey sign-in was cancelled.");
  }
  const userHandle = assertion.response.userHandle;
  if ((userHandle && bytesToHex(new Uint8Array(userHandle)) !== handleHash(user)) || (!userHandle && !credentialId)) {
    throw new Error("Choose the passkey associated with this handle.");
  }
  const result = prfResult(assertion)?.results?.first;
  if (result?.byteLength !== 32) {
    throw new Error("This passkey did not provide PRF output. Use a supported passkey provider for this account.");
  }
  return new Uint8Array(result);
}

export async function createPasskey(user: string) {
  requireWebAuthn();
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { name: "Anchor Chat", id: location.hostname },
      user: { id: Uint8Array.from(hexToBytes(handleHash(user))), name: `@${user}`, displayName: `@${user}` },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      attestation: "none",
      timeout: promptTimeout,
      extensions: extension as AuthenticationExtensionsClientInputs,
    },
  });
  if (!(credential instanceof PublicKeyCredential) || !(credential.response instanceof AuthenticatorAttestationResponse)) {
    throw new Error("Passkey creation was cancelled.");
  }
  const prf = prfResult(credential);
  if (!prf?.enabled) throw new Error("This passkey provider does not support PRF. Choose a supported provider and try again.");
  const spki = credential.response.getPublicKey();
  if (!spki) throw new Error("The browser did not return the passkey’s P-256 public key.");
  const key = await crypto.subtle.importKey("spki", spki, curve, true, ["verify"]);
  const xy = rawPublicKeyHex(await crypto.subtle.exportKey("raw", key));
  const result = prf.results?.first;
  const seed = result?.byteLength === 32 ? new Uint8Array(result) : await readPasskeySeed(user, credential.rawId);
  // Coinbase Smart Account encodes its WebAuthn owner as x || y, without the SEC1 prefix.
  return { seed, owner: { id: credential.id, publicKey: `0x${xy.slice(4)}` as const } };
}

export async function deriveMaster(seed: Uint8Array<ArrayBuffer>, scope: string): Promise<MasterIdentity> {
  try {
    if (seed.length !== 32) throw new Error("Invalid PRF seed length.");
    const source = await crypto.subtle.importKey("raw", seed, "HKDF", false, ["deriveBits"]);
    for (let counter = 0; counter < 256; counter++) {
      const scalar = new Uint8Array(await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: utf8("anchor-chat/v1/master"), info: utf8(`${scope}/p256/${counter}`) },
        source, 256,
      ));
      try {
        if (!p256.utils.isValidSecretKey(scalar)) continue;
        const raw = p256.getPublicKey(scalar, false);
        const privateKey = await crypto.subtle.importKey("jwk", {
          kty: "EC", crv: "P-256", x: base64(raw.subarray(1, 33)), y: base64(raw.subarray(33)), d: base64(scalar),
        }, curve, false, ["sign"]);
        return { publicKey: bytesToHex(raw), privateKey };
      } finally {
        scalar.fill(0);
      }
    }
    throw new Error("Unable to derive a valid master key.");
  } finally {
    seed.fill(0);
  }
}
