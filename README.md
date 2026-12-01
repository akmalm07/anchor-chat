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
2. Bootstrap the frontend and relay Workers in Cloudflare and create one Editor token scoped to each Worker. Assign the tokens to separate release environments.
3. Provide a Base Sepolia `IdentityRegistry` address, or use an authorized Foundry keystore account with Sepolia ETH to deploy the contract.

   ```sh
   cd contracts
   forge create --broadcast --rpc-url https://sepolia.base.org --account anchor-sepolia src/IdentityRegistry.sol:IdentityRegistry
   ```

4. Configure the reviewed release workflow described below. Set the GitHub variable `ANCHOR_REGISTRY_RPC_URLS` to a JSON array of three public HTTPS Base Sepolia RPC URLs from independent operators. All three must support browser CORS and EIP-1898 block-hash-scoped canonical `eth_call`. The first also handles transaction submission and fee reads. The release checks the registry quorum, Coinbase Smart Account factory and ERC-4337 EntryPoint.
5. Configure `PIMLICO_API_KEY`, `PIMLICO_POLICY_ID`, `PIMLICO_MAX_OP_WEI` and `PIMLICO_GLOBAL_WEI` on the private relay. Create a Base Sepolia-only Pimlico policy with global and per-operation spending limits. The local caps are positive decimal wei values. The global authorization budget reserves the full per-operation cap per account and does not reset automatically. Use the relay's scoped Cloudflare credential to set runtime secrets, for example `npm exec -- wrangler secret put PIMLICO_API_KEY --config wrangler.relay.jsonc`.
6. Set `DEVICE_LIST_RELAYER_KEY` as a relay secret using the same command pattern. Use a dedicated transaction signer funded with Base Sepolia ETH for device-list updates.
7. Open the resulting HTTPS URL and confirm that creating an account produces a successful sponsored user operation on Base Sepolia.

### Reviewed hosted releases

Protect `main` with required pull-request reviews and restrict bypass privileges. Create GitHub environments named `anchor-relay-release` and `anchor-frontend-release`. For both, require a separate reviewer, prevent self-review, restrict deployments to protected branches and disable administrator bypass where supported. The workflow checks for branch protection and required reviewers before releasing.

Set `CLOUDFLARE_ACCOUNT_ID` and the public `ANCHOR_REGISTRY_ADDRESS` as repository variables. The workflow resolves one target for both jobs. Store `CLOUDFLARE_RELAY_API_TOKEN` only in the relay environment and `CLOUDFLARE_FRONTEND_API_TOKEN` only in the frontend environment. Remove broad Worker edit grants from accounts whose role is limited to deploying the relay. Keep account-level administrative access separate for bootstrap and incident recovery.

Dispatch **Reviewed Anchor Chat release** from `main`. The jobs run checks, obtain approval and deploy the relay followed by the frontend. Confirm the dashboard settings and positive and negative credential-scope tests before relying on the gates. Plans without required environment reviewers need an equivalent externally enforced approval gate.

## Physical-device acceptance

Use the same HTTPS hostname on two devices signed in to the same passkey provider account, with passkey sync enabled. Record the device OS, browser version and passkey provider for each.

1. Create an account on device A. Sign in to the same handle on device B using that synced passkey. B should show the same handle, an empty message history and two linked devices.
2. Sign up for a second handle in a separate browser profile. Exchange messages with it and verify delivery on both linked devices. Close one linked device’s app, send a message, then reopen the app to verify offline delivery.
3. Revoke B from device A. B should become inactive. Sign out of A and sign in again with the original passkey. The handle should recover with a fresh device certificate and an empty history.

## Protocol and preview boundaries

- Handles are normalized ASCII and registered on a first-claim basis. The registry stores the normalized handle hash, the smart account owner, the master public key and its version. Hosted registry reads require matching responses from two of three configured RPC providers.
- A separate frontend Worker serves the trusted client and registry configuration. The private relay runs behind a Service binding. The frontend accepts JSON data and WebSocket upgrades from the relay and supplies its own response headers.
- The PRF result stays in the browser. HKDF derives a deterministic P-256 master signing key scoped to the chain and registry. The master signs 30-day device certificates and revocations. P-256 device signing keys authenticate the relay connection and envelopes. Olm device keys and one-time prekeys establish independent per-device ratchet sessions.
- Signed Olm envelopes bind the sender, intended peer, recipient device, message ID, timestamp, and ratchet session. The relay sees routing metadata and can delay or drop delivery. The relay clears each queued payload on acknowledgment and otherwise expires it after seven days. Linked-device copies are best effort.
- Browser keys use Web Crypto’s non-extractable flag. Hardware backing and complete memory erasure depend on the browser and platform. A fresh device starts with empty history. A synced passkey restores the existing identity. An optional, pre-enrolled offline recovery code authorizes a replacement passkey, revokes old devices and is consumed on-chain.
- Clients verify current device authorization against the registry. The relay can interrupt delivery by withholding certificates or one-time prekeys. A device has a finite prekey pool and can re-enroll for fresh prekeys. Read ARCHATECURE.md for the tested ratchet properties and their limits. Handle squatting, relay availability and application distribution are separate trust concerns.
