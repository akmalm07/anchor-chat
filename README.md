# Anchor Chat

**A browser-based, end-to-end encrypted messenger built around passkeys and revocable devices.**

Anchor Chat is a full-stack portfolio project about a deceptively simple problem. A user should be able to sign in with a passkey, link a second device, and message someone who is offline. The browser still needs to independently decide which devices are authorized to read that message, even if the relay returns an outdated device list.

The stack is **Next.js, React, and TypeScript** for the client, **Rust and WebAssembly** for the Olm ratchet, **Solidity and Base Sepolia** for the identity registry, and **Cloudflare Workers and Durable Objects** for delivery.

## How a message gets delivered

1. **Sign in and authorize a device.** WebAuthn PRF lets the browser derive a stable account key from a compatible passkey. The account key signs a certificate for the device's messaging keys and authorizes it in the on-chain roster.
2. **Check who can read it.** The browser verifies the latest registry state before sending. In hosted mode, two of three RPC providers must agree on the same recent block hash and registry result. Each certificate from the relay must match a current registry entry.
3. **Encrypt per device and queue offline deliveries.** A peer device's published one-time prekeys let an Olm session start while that device is offline. Each authorized recipient device gets its own signed ciphertext envelope. The private relay queues undelivered envelopes for up to seven days.
4. **Persist before acknowledging.** The recipient verifies both devices, decrypts in the browser, and commits the message and updated ratchet state together in IndexedDB. It acknowledges delivery after the transaction completes.

```mermaid
flowchart LR
    Sender["Sender browser"]
    Registry["Base Sepolia identity registry"]
    Frontend["Frontend Worker"]
    Relay["Private relay and mailbox"]
    Receiver["Recipient browser"]

    Sender -->|"Verify device roster"| Registry
    Sender -->|"Send encrypted envelopes"| Frontend
    Frontend <-->|"Service binding"| Relay
    Frontend -->|"Deliver queued or live ciphertext"| Receiver
    Receiver -->|"Verify both devices"| Registry
```

## Engineering decisions and tradeoffs

| Decision | What it buys | What it costs |
| --- | --- | --- |
| **Put identity and device authorization on-chain** | Clients can verify revocation independently of the message relay. Chat traffic stays off-chain, so messages incur zero blockchain gas. | Device changes need transactions, and the roster is public. Provider disagreement can pause sending. The quorum depends on two honest providers with compatible views. |
| **Use vodozemac Olm through WebAssembly** | Device pairs can establish sessions asynchronously and advance their keys as messages are exchanged. The project reuses an established Rust implementation. | Each linked device adds an envelope and a session. The prekey pool is finite. Concurrent starts, out-of-order delivery and tab coordination need explicit handling. |
| **Store history and ratchet state in the browser** | Encrypted local records keep history in its original browser profile. Web Locks serialize ratchet updates across tabs, and a transaction keeps inbox and ratchet state in sync. | A newly linked device starts with an empty history. Outbound drafts can be lost if the browser closes before the relay accepts them. A compromised browser can use its local keys. |
| **Separate the frontend from the relay** | A private relay handles WebSocket delivery and offline mailboxes while a separate Worker serves the client. Each Worker has a separate release credential. | The relay can still observe routing, timing, IP addresses and ciphertext sizes. It can delay or drop delivery. |
| **Use contact verification and user-held recovery** | Safety numbers and QR codes make key changes visible. An enrolled recovery code can authorize a replacement passkey. | Contact verification is an out-of-band step. The recovery code must be protected like a key, since possession of an active code grants rotation authority. |

## Run the demo

Use Node.js 22 or newer and a browser with a WebAuthn PRF-capable passkey provider.

```sh
npm ci
npm run dev
```

Open [http://localhost:8787](http://localhost:8787). Create two handles in separate browser profiles to see live delivery. Close one profile's chat tab, send another message, then reopen it to see the queued delivery. Local mode starts Anvil and both Workers, so the demo runs without a funded wallet or a Pimlico account.

## What the tests cover

- **Browser flows** include signup, offline delivery across reloads, concurrent tabs, stale relay responses after revocation, QR verification, and interrupted passkey recovery.
- **Protocol and storage tests** cover independent ratchet sessions, out-of-order delivery, rollback checks, replay deduplication, and interrupted database writes. Seeded fuzzing exercises the wire parsers and malformed ciphertext at the WebAssembly boundary.
- **Foundry tests** check roster commitments, authorization, recovery replay protection, and invariants across enrollment and rotation sequences.

```sh
npm run check
npm test
npm run test:contracts
npm run build
```

For the Chromium smoke test, run `npm run dev -- --browser-test` in one terminal and `npm run test:browser` in another. This suite uses virtual passkeys. Hosted behavior across physical devices and passkey providers still needs acceptance testing.

Read the [architecture](ARCHITECTURE.md) for the protocol, storage model, and trust assumptions.

<details>
<summary>Deploy a Base Sepolia preview</summary>

1. Deploy the Solidity registry from a funded Base Sepolia deployer account. Run this from the repo root with Foundry installed.

   ```sh
   cd contracts
   forge create --broadcast --rpc-url https://sepolia.base.org --account anchor-sepolia src/IdentityRegistry.sol:IdentityRegistry
   ```

2. Create the `anchor-chat-preview` and `anchor-chat-preview-relay` Workers in the same Cloudflare account. Choose a stable HTTPS frontend hostname before creating passkeys. Keep the relay private and assign each Worker its own Worker-scoped Editor token.
3. Protect `main` and configure GitHub environments named `anchor-relay-release` and `anchor-frontend-release`. Both require a separate reviewer, self-review prevention, and deployment from protected branches. Save `CLOUDFLARE_RELAY_API_TOKEN` and `CLOUDFLARE_FRONTEND_API_TOKEN` in their respective environments.
4. Set repository variables `CLOUDFLARE_ACCOUNT_ID`, `ANCHOR_REGISTRY_ADDRESS`, and `ANCHOR_REGISTRY_RPC_URLS`. The last value is a JSON array of three independently operated HTTPS Base Sepolia RPC URLs with browser CORS and EIP-1898 support. The first endpoint also handles transaction submission and fee reads.
5. On the private relay, set `DEVICE_LIST_RELAYER_KEY` from a separate signer funded with Base Sepolia test ETH. Configure `PIMLICO_API_KEY`, `PIMLICO_POLICY_ID`, `PIMLICO_MAX_OP_WEI`, and `PIMLICO_GLOBAL_WEI`. Set global and per-operation limits in the Base Sepolia sponsorship policy and enter the application caps as positive decimal wei values. The app reserves the full per-operation cap per account from its lifetime authorization budget.
6. Run the [reviewed release workflow](.github/workflows/anchor-release.yml) from `main`. Approve the relay job and then the frontend job. On the published URL, create two fresh accounts, test offline delivery, and verify linking and revocation on physical devices.

The deployer pays for registry deployment. Pimlico sponsorship covers signups, and the funded relay signer pays for device and recovery updates.

</details>
