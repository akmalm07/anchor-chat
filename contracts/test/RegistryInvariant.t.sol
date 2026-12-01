// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RegistryTestKeys} from "./IdentityRegistry.t.sol";

contract RegistryActions is RegistryTestKeys {
    IdentityRegistry internal immutable registry;
    uint256 internal signer = 1;
    uint32 internal keyVersion = 1;
    uint64 internal listVersion;
    uint64 internal revision;
    bytes32 internal commitment;
    bytes32 internal roster;
    bool internal backupActive;

    constructor() {
        registry = new IdentityRegistry();
        registry.registerMasterKey(ALICE, KEY);
        roster = keccak256(abi.encode(new IdentityRegistry.DeviceEntry[](0)));
    }

    function commit(uint8 size, uint256 seed) external {
        IdentityRegistry.DeviceEntry[] memory entries = new IdentityRegistry.DeviceEntry[](size % 9);
        for (uint256 i; i < entries.length; ++i) {
            entries[i] = IdentityRegistry.DeviceEntry(bytes16(uint128(i + 1)),
                bytes32(uint256(keccak256(abi.encode(seed, i))) | 1), uint64(block.timestamp + 600));
        }
        uint64 deadline = uint64(block.timestamp + 180);
        uint64 next = listVersion + 1;
        bytes32 digest = sha256(abi.encode("anchor-chat/device-list/v1", block.chainid, address(registry), ALICE,
            keyVersion, next, deadline, entries));
        (bytes32 r, bytes32 s) = VM.signP256(signer, digest);
        registry.commitDevices(ALICE, keyVersion, next, deadline, entries, r, s);
        (bool replay,) = address(registry).call(abi.encodeCall(registry.commitDevices,
            (ALICE, keyVersion, next, deadline, entries, r, s)));
        require(!replay);
        listVersion = next;
        commitment = digest;
        roster = keccak256(abi.encode(entries));
    }

    function configure() external {
        if (backupActive) return;
        uint64 deadline = uint64(block.timestamp + 180);
        uint64 next = revision + 1;
        (bytes32 r, bytes32 s) = VM.signP256(signer, recoveryDigest("set-recovery", next, deadline, BACKUP));
        registry.setRecoveryKey(ALICE, keyVersion, next, deadline, BACKUP, r, s);
        revision = next;
        backupActive = true;
    }

    function rotate() external {
        if (!backupActive) return;
        uint64 deadline = uint64(block.timestamp + 180);
        bytes memory newKey = signer == 1 ? NEW_KEY : KEY;
        bytes32 digest = recoveryDigest("rotate-with-recovery", revision, deadline, newKey);
        (bytes32 r, bytes32 s) = VM.signP256(signer, digest);
        (bool oldKey,) = address(registry).call(abi.encodeCall(registry.rotateWithRecovery,
            (ALICE, keyVersion, revision, deadline, newKey, r, s)));
        require(!oldKey);
        (r, s) = VM.signP256(2, digest);
        registry.rotateWithRecovery(ALICE, keyVersion, revision, deadline, newKey, r, s);
        signer = signer == 1 ? 3 : 1;
        ++keyVersion;
        listVersion = 0;
        commitment = bytes32(0);
        roster = keccak256(abi.encode(new IdentityRegistry.DeviceEntry[](0)));
        backupActive = false;
    }

    function checkState() external view {
        (IdentityRegistry.Identity memory identity, IdentityRegistry.DeviceList memory list) = registry.getAccount(ALICE);
        IdentityRegistry.Recovery memory recovery = registry.getRecovery(ALICE);
        require(identity.owner == address(this) && identity.keyVersion == keyVersion);
        require(keccak256(identity.masterPubKey) == keccak256(signer == 1 ? KEY : NEW_KEY));
        require(list.version == listVersion && list.entries.length <= 8 && list.commitment == commitment);
        require(keccak256(abi.encode(list.entries)) == roster);
        require(recovery.revision == revision);
        require(backupActive ? keccak256(recovery.publicKey) == keccak256(BACKUP) : recovery.publicKey.length == 0);
    }

    function recoveryDigest(string memory action, uint64 version, uint64 deadline, bytes memory key) private view returns (bytes32) {
        return sha256(abi.encode("anchor-chat/recovery/v1", action, block.chainid, address(registry),
            ALICE, keyVersion, version, deadline, key));
    }
}

contract RegistryInvariantTest {
    RegistryActions private actions;

    function setUp() public {
        actions = new RegistryActions();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(actions);
    }

    function invariantRegistryMatchesAuthorizedTransitions() public view {
        actions.checkState();
    }
}
