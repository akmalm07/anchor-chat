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

    event IdentityRegistered(bytes32 indexed handleHash, address indexed owner, bytes masterPubKey);
    event MasterKeyRotated(bytes32 indexed handleHash, bytes newMasterPubKey, uint32 newVersion);
    event DeviceListCommitted(bytes32 indexed handleHash, uint64 version, bytes32 commitment);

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

    function rotateMasterKey(bytes32 handleHash, bytes calldata newMasterPubKey) external {
        Identity storage identity = identities[handleHash];
        if (identity.owner != msg.sender) revert Unauthorized();
        validateKey(newMasterPubKey);
        identity.masterPubKey = newMasterPubKey;
        identity.updatedAt = uint64(block.timestamp);
        uint32 nextVersion = ++identity.keyVersion;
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
            deadline < block.timestamp || deadline > block.timestamp + 300 || entries.length > 8) revert InvalidDeviceList();
        for (uint256 i; i < entries.length; ++i) {
            if (entries[i].certificateHash == bytes32(0) || (i > 0 && entries[i - 1].id >= entries[i].id)) {
                revert InvalidDeviceList();
            }
        }
        bytes32 commitment = sha256(abi.encode("anchor-chat/device-list/v1", block.chainid, address(this),
            handleHash, keyVersion, version, deadline, entries));
        bytes memory key = identity.masterPubKey;
        bytes32 x;
        bytes32 y;
        assembly ("memory-safe") {
            x := mload(add(key, 33))
            y := mload(add(key, 65))
        }
        if (!P256.verify(commitment, r, s, x, y)) revert Unauthorized();
        list.version = version;
        list.commitment = commitment;
        delete list.entries;
        for (uint256 i; i < entries.length; ++i) list.entries.push(entries[i]);
        emit DeviceListCommitted(handleHash, version, commitment);
    }

    function validateKey(bytes calldata key) private pure {
        if (key.length != 65 || key[0] != 0x04) revert InvalidKey();
    }
}
