# Anchor Chat

Anchor Chat is a browser-based, one-to-one encrypted messenger. A passkey with WebAuthn PRF restores the master identity. Each authorized browser stores its own device keys and encrypted history. Base anchors the account’s public key, and a Cloudflare Durable Object routes encrypted messages to devices.

## Run locally

Use Node.js 22 or newer. The optional Foundry binaries install on supported macOS, Linux and Windows platforms. You can also use `forge` and `anvil` from your PATH.

```sh
npm ci
npm run dev
```

Open [http://localhost:8787](http://localhost:8787). Keep the hostname as `localhost` so the browser can use passkeys. Local mode uses an Anvil registry and a disposable funded development account to register handles. The browser still reads and verifies identities from that chain. Local mode binds to loopback and does not use the Sepolia paymaster.

```sh
npm run check
npm test
npm run test:contracts
npm run build
```

To run the browser smoke test, start `npm run dev -- --browser-test` in one terminal and run `npm run test:browser` in another. Install Chrome or set `ANCHOR_TEST_BROWSER` to an installed Chromium browser supported by Playwright CLI. The smoke test uses virtual PRF authenticators and two IndexedDB origins on the same relying party. It covers live delivery, offline delivery, reply, sign-out recovery, linked-device fan-out and revocation.

## Deploy a Base Sepolia preview

1. Choose the stable HTTPS hostname before creating test passkeys. The Worker’s `workers.dev` hostname is suitable for preview. A custom domain needs the relevant Cloudflare zone permissions.
2. Authenticate Wrangler with `npm exec -- wrangler login` or configure scoped Cloudflare deployment credentials in the deployment environment.
3. Provide a Base Sepolia `IdentityRegistry` address, or use an authorized Foundry keystore account with Sepolia ETH to deploy the contract.

   ```sh
   cd contracts
   forge create --broadcast --rpc-url https://sepolia.base.org --account anchor-sepolia src/IdentityRegistry.sol:IdentityRegistry
   ```

4. From the repo root, set `ANCHOR_REGISTRY_ADDRESS` to the deployed address and run `npm run deploy:preview`. The script checks the network, registry, Coinbase Smart Account factory and ERC-4337 EntryPoint before deploying. Set `ANCHOR_PUBLIC_RPC_URL` only if using a different browser-accessible HTTPS Base Sepolia RPC. This endpoint is public browser configuration.
5. Set the Pimlico API key on the private relay with `npm exec -- wrangler secret put PIMLICO_API_KEY --config wrangler.relay.jsonc`. You can set the optional `PIMLICO_POLICY_ID` the same way. The relay accepts sponsorship requests for fresh Coinbase passkey accounts calling this registry’s registration method. Store the API key and deployment credentials outside the repo.
6. Set `DEVICE_LIST_RELAYER_KEY` as a relay secret using the same command pattern. Use a dedicated transaction signer funded with Base Sepolia ETH for device-list updates.
7. Open the resulting HTTPS URL and confirm that creating an account produces a successful sponsored user operation on Base Sepolia.

## Physical-device acceptance

Use the same HTTPS hostname on two devices signed in to the same passkey provider account, with passkey sync enabled. Record the device OS, browser version and passkey provider for each.

1. Create an account on device A. Sign in to the same handle on device B using that synced passkey. B should show the same handle, an empty message history and two linked devices.
2. Sign up for a second handle in a separate browser profile. Exchange messages with it and verify delivery on both linked devices. Close one linked device’s app, send a message, then reopen the app to verify offline delivery.
3. Revoke B from device A. B should become inactive. Sign out of A and sign in again with the original passkey. The handle should recover with a fresh device certificate and an empty history.

## Protocol and preview boundaries

- Handles are normalized ASCII and registered on a first-claim basis. The registry stores the normalized handle hash, the smart account owner, the master public key and its version. The browser relies on its application origin and configured Base RPC for current contract state.
- A separate frontend Worker serves the trusted client and registry configuration. The private relay runs behind a Service binding. The frontend accepts JSON data and WebSocket upgrades from the relay and supplies its own response headers.
- The PRF result stays in the browser. HKDF derives a deterministic P-256 master signing key scoped to the chain and registry. The master signs 30-day device certificates and revocations. P-256 device signing keys authenticate the relay connection and envelopes. Olm device keys and one-time prekeys establish independent per-device ratchet sessions.
- Signed Olm envelopes bind the sender, intended peer, recipient device, message ID, timestamp, and ratchet session. The relay sees routing metadata and can delay or drop delivery. The relay clears each queued payload on acknowledgment and otherwise expires it after seven days. Linked-device copies are best effort.
- Browser keys use Web Crypto’s non-extractable flag. Hardware backing and complete memory erasure depend on the browser and platform. A fresh device starts with empty history. A synced passkey restores the existing identity. An optional, pre-enrolled offline recovery code authorizes a replacement passkey, revokes old devices and is consumed on-chain.
- Clients verify current device authorization against the registry. The relay can interrupt delivery by withholding certificates or one-time prekeys. A device has a finite prekey pool and can re-enroll for fresh prekeys. Read ARCHATECURE.md for the tested ratchet properties and their limits. Handle squatting, relay availability and application distribution are separate trust concerns.
