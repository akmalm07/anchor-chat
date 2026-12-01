# Anchor Chat architecture

## Device authorization

Each identity has a registry key version and a versioned device list. A passkey-derived P-256 master key signs updates bound to the chain, registry, handle, key version, next list version, deadline, and full ordered set of device entries. Each entry contains a device ID, certificate hash, and expiry. The Solidity registry verifies signatures with OpenZeppelin P-256 and rejects stale versions. A master-key rotation clears the device list.

The browser reads the current identity and device list together from the configured RPC. It matches independently verified relay certificates against on-chain entries and pauses sending when an active certificate is missing. Uncommitted certificates are excluded. It rechecks both accounts after preparing ciphertext and before dispatch. IndexedDB retains the highest observed list version, its commitment, and signed revocations across sessions and sign-out. Revocation records expire after the maximum lifetime of the revoked certificate. The relay can withhold certificates, which can interrupt delivery. An honest, current RPC and an uncompromised frontend are required. Chain propagation and a concurrent change between the last check and dispatch leave an in-flight window.

Enrollment, explicit revocation, and online sign-out submit on-chain device list updates. Sign-out clears local keys if an update cannot be confirmed and warns that the device may still be authorized. On Sepolia, configure a dedicated, funded `DEVICE_LIST_RELAYER_KEY` as a private relay secret. It submits master-signed updates and pays their gas. Local mode uses Anvil's funded development account. Deploy the updated registry at a new address, which changes the identity derivation scope. Existing registries require a separate migration plan.

## Messaging, identity and deployment

The current message format uses static P-256 agreement per device and derives a separate authenticated encryption key per packet. It lacks forward secrecy and post-compromise security. The relay holds ciphertext temporarily for offline delivery and sees routing metadata. Frontend assets and registry configuration are served separately from the relay. The current recovery flow requires the original synced passkey. Contact safety numbers, replacement-passkey recovery, mandatory sponsorship policy, and production release controls are pending.
