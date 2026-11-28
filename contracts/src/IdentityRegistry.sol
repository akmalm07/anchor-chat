// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract IdentityRegistry {
    struct Identity {
        address owner;
        bytes masterPubKey;
        uint64 updatedAt;
        uint32 keyVersion;
    }

    mapping(bytes32 => Identity) private identities;

    event IdentityRegistered(bytes32 indexed handleHash, address indexed owner, bytes masterPubKey);
    event MasterKeyRotated(bytes32 indexed handleHash, bytes newMasterPubKey, uint32 newVersion);

    error HandleAlreadyTaken();
    error Unauthorized();
    error InvalidKey();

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
        emit MasterKeyRotated(handleHash, newMasterPubKey, nextVersion);
    }

    function getIdentity(bytes32 handleHash) external view returns (Identity memory) {
        return identities[handleHash];
    }

    function validateKey(bytes calldata key) private pure {
        if (key.length != 65 || key[0] != 0x04) revert InvalidKey();
    }
}
