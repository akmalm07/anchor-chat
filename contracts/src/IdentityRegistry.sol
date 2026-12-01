// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

contract IdentityRegistry {
    struct Identity {
        address owner;
        bytes masterPubKey;
        uint64 updatedAt;
        uint32 keyVersion;
    }

    mapping(bytes32 => Identity) private identities;
    struct DeviceEntry {
        bytes16 id;
        bytes32 certificateHash;
        uint64 expiresAt;
    }
    struct DeviceList {
        uint64 version;
        bytes32 commitment;
        DeviceEntry[] entries;
    }
    mapping(bytes32 => DeviceList) private deviceLists;
    struct Recovery {
        uint64 revision;
        bytes publicKey;
    }
    mapping(bytes32 => Recovery) private recovery;

    event IdentityRegistered(bytes32 indexed handleHash, address indexed owner, bytes masterPubKey);
    event MasterKeyRotated(bytes32 indexed handleHash, bytes newMasterPubKey, uint32 newVersion);
    event DeviceListCommitted(bytes32 indexed handleHash, uint64 version, bytes32 commitment);
    event RecoveryKeyConfigured(bytes32 indexed handleHash, uint64 revision);

    error HandleAlreadyTaken();
    error Unauthorized();
    error InvalidKey();
    error InvalidDeviceList();

    function registerMasterKey(bytes32 handleHash, bytes calldata masterPubKey) external {
        if (identities[handleHash].owner != address(0)) revert HandleAlreadyTaken();
        validateKey(masterPubKey);
        identities[handleHash] = Identity(msg.sender, masterPubKey, uint64(block.timestamp), 1);
        emit IdentityRegistered(handleHash, msg.sender, masterPubKey);
    }

    function getRecovery(bytes32 handleHash) external view returns (Recovery memory) {
        return recovery[handleHash];
    }

    function setRecoveryKey(
        bytes32 handleHash, uint32 keyVersion, uint64 revision, uint64 deadline, bytes calldata newKey, bytes32 r, bytes32 s
    ) external {
        Identity storage identity = identities[handleHash];
        Recovery storage backup = recovery[handleHash];
        if (identity.owner == address(0) || backup.publicKey.length != 0 ||
            identity.keyVersion != keyVersion || backup.revision + 1 != revision ||
            !validDeadline(deadline)) revert Unauthorized();
        validateKey(newKey);
        if (keccak256(newKey) == keccak256(identity.masterPubKey) ||
            !isSigned(identity.masterPubKey, recoveryDigest("set-recovery", handleHash, keyVersion, revision, deadline, newKey), r, s)) {
            revert Unauthorized();
        }
        backup.revision = revision;
        backup.publicKey = newKey;
        emit RecoveryKeyConfigured(handleHash, revision);
    }

    function rotateWithRecovery(
        bytes32 handleHash, uint32 keyVersion, uint64 revision, uint64 deadline, bytes calldata newMasterPubKey, bytes32 r, bytes32 s
    ) external {
        Identity storage identity = identities[handleHash];
        Recovery storage backup = recovery[handleHash];
        if (backup.publicKey.length == 0 || identity.keyVersion != keyVersion || backup.revision != revision ||
            !validDeadline(deadline)) revert Unauthorized();
        validateKey(newMasterPubKey);
        if (keccak256(newMasterPubKey) == keccak256(identity.masterPubKey) ||
            keccak256(newMasterPubKey) == keccak256(backup.publicKey) ||
            !isSigned(backup.publicKey, recoveryDigest("rotate-with-recovery", handleHash, keyVersion, revision, deadline, newMasterPubKey), r, s)) {
            revert Unauthorized();
        }
        identity.masterPubKey = newMasterPubKey;
        identity.updatedAt = uint64(block.timestamp);
        uint32 nextVersion = ++identity.keyVersion;
        delete backup.publicKey;
        delete deviceLists[handleHash];
        emit MasterKeyRotated(handleHash, newMasterPubKey, nextVersion);
    }

    function getIdentity(bytes32 handleHash) external view returns (Identity memory) {
        return identities[handleHash];
    }

    function getAccount(bytes32 handleHash) external view returns (Identity memory, DeviceList memory) {
        return (identities[handleHash], deviceLists[handleHash]);
    }

    function commitDevices(
        bytes32 handleHash, uint32 keyVersion, uint64 version, uint64 deadline,
        DeviceEntry[] calldata entries, bytes32 r, bytes32 s
    ) external {
        Identity storage identity = identities[handleHash];
        DeviceList storage list = deviceLists[handleHash];
        if (identity.owner == address(0) || keyVersion != identity.keyVersion || version != list.version + 1 ||
            !validDeadline(deadline) || entries.length > 8) revert InvalidDeviceList();
        for (uint256 i; i < entries.length; ++i) {
            if (entries[i].certificateHash == bytes32(0) || (i > 0 && entries[i - 1].id >= entries[i].id)) {
                revert InvalidDeviceList();
            }
        }
        bytes32 commitment = sha256(abi.encode("anchor-chat/device-list/v1", block.chainid, address(this),
            handleHash, keyVersion, version, deadline, entries));
        if (!isSigned(identity.masterPubKey, commitment, r, s)) revert Unauthorized();
        list.version = version;
        list.commitment = commitment;
        delete list.entries;
        for (uint256 i; i < entries.length; ++i) list.entries.push(entries[i]);
        emit DeviceListCommitted(handleHash, version, commitment);
    }

    function coordinates(bytes memory key) private pure returns (bytes32 x, bytes32 y) {
        assembly ("memory-safe") {
            x := mload(add(key, 33))
            y := mload(add(key, 65))
        }
    }

    function isSigned(bytes memory key, bytes32 digest, bytes32 r, bytes32 s) private view returns (bool) {
        (bytes32 x, bytes32 y) = coordinates(key);
        return P256.verify(digest, r, s, x, y);
    }

    function validDeadline(uint64 deadline) private view returns (bool) {
        return deadline >= block.timestamp && deadline <= block.timestamp + 300;
    }

    function recoveryDigest(string memory action, bytes32 handleHash, uint32 keyVersion, uint64 revision, uint64 deadline, bytes calldata key)
        private view returns (bytes32) {
        return sha256(abi.encode("anchor-chat/recovery/v1", action, block.chainid, address(this), handleHash, keyVersion, revision, deadline, key));
    }

    function validateKey(bytes calldata key) private pure {
        if (key.length != 65 || key[0] != 0x04) revert InvalidKey();
        (bytes32 x, bytes32 y) = coordinates(key);
        if (!P256.isValidPublicKey(x, y)) revert InvalidKey();
    }
}
