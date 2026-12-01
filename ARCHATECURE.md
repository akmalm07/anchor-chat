# Anchor Chat architecture

## Device authorization

Each identity has a registry key version and a versioned device list. A passkey-derived P-256 master key signs updates bound to the chain, registry, handle, key version, next list version, deadline, and full ordered set of device entries. Each entry contains a device ID, certificate hash, and expiry. The Solidity registry verifies signatures with OpenZeppelin P-256 and rejects stale versions. A master-key rotation clears the device list.

The browser reads the current identity and device list together from the configured RPC. It matches independently verified relay certificates against on-chain entries and pauses sending when an active certificate is missing. Uncommitted certificates are excluded. It rechecks both accounts after preparing ciphertext and before dispatch. IndexedDB retains the highest observed list version, its commitment, and signed revocations across sessions and sign-out. Revocation records expire after the maximum lifetime of the revoked certificate. The relay can withhold certificates, which can interrupt delivery. An honest, current RPC and an uncompromised frontend are required. Chain propagation and a concurrent change between the last check and dispatch leave an in-flight window.

Enrollment, explicit revocation, and online sign-out submit on-chain device list updates. Sign-out clears local keys if an update cannot be confirmed and warns that the device may still be authorized. On Sepolia, configure a dedicated, funded `DEVICE_LIST_RELAYER_KEY` as a private relay secret. It submits master-signed updates and pays their gas. Local mode uses Anvil's funded development account. Deploy the updated registry at a new address, which changes the identity derivation scope. Existing registries require a separate migration plan.

## Message encryption

The browser uses Matrix's maintained vodozemac Rust library through a thin WebAssembly adapter. The native Signal package requires a Node addon. vodozemac supplies Olm's Double Ratchet and asynchronous three-DH session setup. Anchor Chat selects its full-length MAC configuration, exposed upstream as Olm v2. The vodozemac core has a published independent audit. That audit does not cover Anchor Chat's adapter or the current full application.

Device certificates bind the Olm identity key and 32 one-time prekeys. The relay allocates prekeys to authenticated, registry-authorized device pairs. The client checks the returned key against the certificate. Successful inbound session creation consumes the private prekey. The pool is finite, and starting a fresh device replenishes it. A withholding relay can affect availability, and pair sessions are independent across recipient and linked devices.

The browser accepts only the new ratcheted envelope format. Signed envelopes bind the sender, recipient, device, protocol, session ID, type, and ciphertext. A device can hold two sessions per peer device to handle simultaneous starts. Web Locks serialize state updates across tabs, IndexedDB encrypts ratchet state under the device's non-extractable storage key, and an inbound message and its updated ratchet state share one transaction before acknowledgment. The relay's queue stays ciphertext-only. Historic envelopes from the previous protocol require the original client, and the local runner deploys a fresh registry for new testing.

Tests demonstrate decryption of out-of-order messages, independent device sessions, failure to decrypt a consumed message with later session state, and recovery from a passive session-state compromise after a fresh DH exchange. The ratchet cannot protect plaintext already stored on a compromised device or recover while the attacker remains in control of the browser. The relay can see routing metadata and can deny delivery.

To regenerate the checked-in bindings, use Rust 1.96.1 with the `wasm32-unknown-unknown` target and wasm-bindgen CLI 0.2.130, then run `node scripts/build-olm.mjs`.

## Identity and deployment

Frontend assets and registry configuration are served separately from the relay. The current recovery flow requires the original synced passkey. Contact safety numbers, replacement-passkey recovery, mandatory sponsorship policy, and production release controls are pending.
