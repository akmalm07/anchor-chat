# Anchor Chat architecture

## Device authorization

Each identity has a registry key version and a versioned device list. A passkey-derived P-256 master key signs updates bound to the chain, registry, handle, key version, next list version, deadline, and full ordered set of device entries. Each entry contains a device ID, certificate hash, and expiry. The Solidity registry verifies signatures with OpenZeppelin P-256 and rejects stale versions. A master-key rotation clears the device list.

Hosted identity, device-list and recovery reads query three configured Base Sepolia RPC hosts independently. Each vote checks the chain ID, recent block time, and the exact block hash and result of an EIP-1898 canonical call at a shared height. Two agreeing votes are required. The browser matches verified relay certificates against on-chain entries, pauses sending when an active certificate is missing, and rechecks both accounts before dispatch. IndexedDB retains the highest observed list version, its commitment, and signed revocations across sessions and sign-out. Revocation records expire after the maximum lifetime of the revoked certificate.

This quorum depends on an uncompromised frontend and clock, independently operated backends, and two honest providers with compatible views. Distinct hostnames alone do not demonstrate operator independence. Block headers more than 30 seconds behind the client clock are rejected. The quorum reads recent sequencer state and does not verify Base derivation or L1 finality. Provider disagreement can interrupt delivery. Propagation, reorgs and concurrent changes after the last check leave an in-flight window. Local Anvil uses one explicitly configured loopback endpoint. The first hosted endpoint also handles transaction submission and fee reads, which may affect availability.

Enrollment, explicit revocation, and online sign-out submit on-chain device list updates. Sign-out clears local keys if an update cannot be confirmed and warns that the device may still be authorized. On Sepolia, configure a dedicated, funded `DEVICE_LIST_RELAYER_KEY` as a private relay secret. It submits master-signed updates and pays their gas. Local mode uses Anvil's funded development account. Deploy the updated registry at a new address, which changes the identity derivation scope. Existing registries require a separate migration plan.

Before decrypting an inbound envelope, the browser verifies current registry membership and the exact signed certificate for both devices and checks its persistent checkpoints. This path does not need the relay's directory or revocation declarations. A relay disconnect is not by itself proof of revocation. The relay also checks both devices' committed membership before allocating a prekey. A queued message from a subsequently revoked device can be dropped because the receiver cannot prove it was encrypted before revocation.

## Message encryption

The browser uses Matrix's maintained vodozemac Rust library through a thin WebAssembly adapter. The native Signal package requires a Node addon. vodozemac supplies Olm's Double Ratchet and asynchronous three-DH session setup. Anchor Chat selects its full-length MAC configuration, exposed upstream as Olm v2. The vodozemac core has a published independent audit. That audit does not cover Anchor Chat's adapter or the current full application.

Device certificates bind the Olm identity key and 32 one-time prekeys. The relay allocates prekeys to authenticated, registry-authorized device pairs. The client checks the returned key against the certificate. Successful inbound session creation consumes the private prekey. The pool is finite, and starting a fresh device replenishes it. A withholding relay can affect availability, and pair sessions are independent across recipient and linked devices.

The browser accepts only the new ratcheted envelope format. Signed envelopes bind the sender, recipient, device, protocol, session ID, type, and ciphertext. A device can hold two sessions per peer device to handle simultaneous starts. Web Locks serialize state updates across tabs, IndexedDB encrypts ratchet state under the device's non-extractable storage key, and an inbound message and its updated ratchet state share one transaction before acknowledgment. The relay's queue stays ciphertext-only. Historic envelopes from the previous protocol require the original client, and the local runner deploys a fresh registry for new testing.

Tests demonstrate decryption of out-of-order messages, independent device sessions, failure to decrypt a consumed message with later session state, and recovery from a passive session-state compromise after a fresh DH exchange. The ratchet cannot protect plaintext already stored on a compromised device or recover while the attacker remains in control of the browser. The relay can see routing metadata and can deny delivery.

To regenerate the checked-in bindings, use Rust 1.96.1 with the `wasm32-unknown-unknown` target and wasm-bindgen CLI 0.2.130, then run `node scripts/build-olm.mjs`.

## Contact verification and recovery

Contacts can compare a safety number over a separate channel or upload an image of the peer's QR code. A symmetric SHA-256 fingerprint binds the application scope, both handles, both master keys and both key versions. Explicit confirmation pins the fingerprint in IndexedDB. A subsequent registry key change blocks outgoing encryption and inbound decryption for a previously verified contact until the new fingerprint is confirmed. Pins belong to the browser profile.

An authenticated user can enroll a randomly generated 256-bit recovery code. The code stays in the browser and is displayed for offline storage before activation. The passkey-derived master authorizes the recovery public key on-chain. An enrolled code cannot be overwritten using the ordinary passkey. The recovery signer can authorize a replacement passkey-derived master key once. Rotation increments the master version, clears authorized devices, and consumes the recovery public key. The relayer cannot authorize either action. The registry's original transaction owner is informational and has no independent key-rotation authority.

Recovery starts fresh local history. A person with the enrolled code can take over the account. Losing both the synced passkey and the recovery code ends recovery. After rotation, generate a new code and confirm the changed identity with contacts.

## Deployment

Frontend assets and registry configuration are served separately from the relay. Hosted release jobs take different Worker-scoped tokens and execute from protected main after checking environment reviewer settings. The relay token never enters the frontend job or app build. The operator must configure GitHub branch and environment protections and Cloudflare roles. Account administrators can change those controls. This repository's hosted target remains Base Sepolia.

Sponsorship requires a server-selected Pimlico policy and explicit wei caps. The relay accepts only the canonical EntryPoint 0.6 operation for a fresh Coinbase passkey account at nonce zero, calling this registry's signup with zero value. Requests are rate-limited by IP and eligible operations by smart-account address. A shared Durable Object atomically reserves each account's worst-case per-operation allowance before paymaster calls. Final submission must fit the existing reservation. Lifetime reservations are conservative and remain allocated after failed or abandoned signups. Provider policy limits remain necessary for billing protection, and registry-list and recovery writes use the separate funded relayer. Live provider behavior and external release protections require verification in the deployment accounts.
