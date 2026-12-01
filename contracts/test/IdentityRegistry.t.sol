// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IdentityRegistry} from "../src/IdentityRegistry.sol";

interface Vm {
    function signP256(uint256 privateKey, bytes32 digest) external pure returns (bytes32, bytes32);
    function prank(address sender) external;
}

abstract contract RegistryTestKeys {
    Vm internal constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 internal constant ALICE = keccak256("alice");
    bytes internal constant KEY =
        hex"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    bytes internal constant BACKUP =
        hex"047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    bytes internal constant NEW_KEY =
        hex"045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032";
    bytes internal constant DIFFERENT_KEY =
        hex"04e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852e0f1575a4c633cc719dfee5fda862d764efc96c3f30ee0055c42c23f184ed8c6";
}

contract IdentityRegistryTest is RegistryTestKeys {
    IdentityRegistry private registry;

    function setUp() public {
        registry = new IdentityRegistry();
    }

    function testRegisterAndRotate() public {
        registry.registerMasterKey(ALICE, KEY);
        IdentityRegistry.Identity memory identity = registry.getIdentity(ALICE);
        require(identity.owner == address(this) && identity.keyVersion == 1);
        require(keccak256(identity.masterPubKey) == keccak256(KEY));
        configureAndRotate();
        require(registry.getIdentity(ALICE).keyVersion == 2);
    }

    function testDuplicateHandleRejected() public {
        registry.registerMasterKey(ALICE, KEY);
        (bool ok, bytes memory result) = address(registry).call(abi.encodeCall(registry.registerMasterKey, (ALICE, KEY)));
        require(!ok && keccak256(result) == keccak256(abi.encodeWithSelector(IdentityRegistry.HandleAlreadyTaken.selector)));
    }

    function testInvalidKeyRejected() public {
        (bool ok, bytes memory result) = address(registry).call(abi.encodeCall(registry.registerMasterKey, (ALICE, hex"04")));
        require(!ok && keccak256(result) == keccak256(abi.encodeWithSelector(IdentityRegistry.InvalidKey.selector)));
    }

    function testUnregisteredHandleCannotRotate() public {
        (bool ok, bytes memory result) = address(registry).call(abi.encodeCall(registry.rotateWithRecovery,
            (ALICE, 1, 1, uint64(block.timestamp + 100), NEW_KEY, bytes32(0), bytes32(0))));
        require(!ok && keccak256(result) == keccak256(abi.encodeWithSelector(IdentityRegistry.Unauthorized.selector)));
    }

    function testFuzzRecoveryAuthorizationBindsDestinationAndCanBeRelayedByAnyone(address sender) public {
        registry.registerMasterKey(ALICE, KEY);
        uint64 deadline = uint64(block.timestamp + 180);
        (bytes32 r, bytes32 s) = VM.signP256(1, recoveryDigest("set-recovery", 1, 1, deadline, BACKUP));
        registry.setRecoveryKey(ALICE, 1, 1, deadline, BACKUP, r, s);
        (r, s) = VM.signP256(2, recoveryDigest("rotate-with-recovery", 1, 1, deadline, NEW_KEY));

        VM.prank(sender);
        require(!tryRecovery(registry, deadline + 1, NEW_KEY, r, s));
        require(!tryRecovery(registry, deadline, DIFFERENT_KEY, r, s));
        require(!tryRecovery(configuredOtherRegistry(deadline), deadline, NEW_KEY, r, s));

        VM.prank(sender);
        registry.rotateWithRecovery(ALICE, 1, 1, deadline, NEW_KEY, r, s);
        IdentityRegistry.Identity memory identity = registry.getIdentity(ALICE);
        require(identity.owner == address(this) && keccak256(identity.masterPubKey) == keccak256(NEW_KEY));
        require(!tryRecovery(registry, deadline, NEW_KEY, r, s) && registry.getRecovery(ALICE).publicKey.length == 0);
    }

    function configuredOtherRegistry(uint64 deadline) private returns (IdentityRegistry other) {
        other = new IdentityRegistry();
        other.registerMasterKey(ALICE, KEY);
        bytes32 digest = sha256(abi.encode("anchor-chat/recovery/v1", "set-recovery", block.chainid,
            address(other), ALICE, uint32(1), uint64(1), deadline, BACKUP));
        (bytes32 r, bytes32 s) = VM.signP256(1, digest);
        other.setRecoveryKey(ALICE, 1, 1, deadline, BACKUP, r, s);
    }

    function tryRecovery(IdentityRegistry target, uint64 deadline, bytes memory next, bytes32 r, bytes32 s) private returns (bool ok) {
        (ok,) = address(target).call(abi.encodeCall(target.rotateWithRecovery, (ALICE, 1, 1, deadline, next, r, s)));
    }

    function testDeviceListCommitRejectsTamperingAndReplay() public {
        registry.registerMasterKey(ALICE, KEY);
        IdentityRegistry.DeviceEntry[] memory entries = new IdentityRegistry.DeviceEntry[](1);
        entries[0] = IdentityRegistry.DeviceEntry(bytes16(uint128(1)), bytes32(uint256(2)), uint64(block.timestamp + 600));
        uint64 deadline = uint64(block.timestamp + 180);
        bytes32 digest = sha256(abi.encode("anchor-chat/device-list/v1", block.chainid, address(registry), ALICE,
            uint32(1), uint64(1), deadline, entries));
        (bytes32 r, bytes32 s) = VM.signP256(1, digest);
        entries[0].certificateHash = bytes32(uint256(3));
        (bool forged,) = address(registry).call(abi.encodeCall(registry.commitDevices, (ALICE, 1, 1, deadline, entries, r, s)));
        require(!forged);
        entries[0].certificateHash = bytes32(uint256(2));
        registry.commitDevices(ALICE, 1, 1, deadline, entries, r, s);
        (, IdentityRegistry.DeviceList memory list) = registry.getAccount(ALICE);
        require(list.version == 1 && list.commitment == digest && list.entries.length == 1);
        (bool stale,) = address(registry).call(abi.encodeCall(registry.commitDevices, (ALICE, 1, 1, deadline, entries, r, s)));
        require(!stale);
        configureAndRotate();
        (, list) = registry.getAccount(ALICE);
        require(list.version == 0 && list.entries.length == 0);
    }

    function configureAndRotate() private {
        uint64 deadline = uint64(block.timestamp + 180);
        (bytes32 r, bytes32 s) = VM.signP256(1, recoveryDigest("set-recovery", 1, 1, deadline, BACKUP));
        registry.setRecoveryKey(ALICE, 1, 1, deadline, BACKUP, r, s);
        (r, s) = VM.signP256(1, recoveryDigest("set-recovery", 1, 2, deadline, NEW_KEY));
        (bool overwrite,) = address(registry).call(abi.encodeCall(registry.setRecoveryKey,
            (ALICE, 1, 2, deadline, NEW_KEY, r, s)));
        require(!overwrite);

        (r, s) = VM.signP256(1, recoveryDigest("rotate-with-recovery", 1, 1, deadline, NEW_KEY));
        (bool oldPasskey,) = address(registry).call(abi.encodeCall(registry.rotateWithRecovery,
            (ALICE, 1, 1, deadline, NEW_KEY, r, s)));
        require(!oldPasskey);
        (r, s) = VM.signP256(2, recoveryDigest("rotate-with-recovery", 1, 1, deadline, NEW_KEY));
        registry.rotateWithRecovery(ALICE, 1, 1, deadline, NEW_KEY, r, s);
        require(keccak256(registry.getIdentity(ALICE).masterPubKey) == keccak256(NEW_KEY));
        require(registry.getRecovery(ALICE).publicKey.length == 0);
        (bool reused,) = address(registry).call(abi.encodeCall(registry.rotateWithRecovery,
            (ALICE, 1, 1, deadline, NEW_KEY, r, s)));
        require(!reused);
    }

    function recoveryDigest(string memory action, uint32 keyVersion, uint64 revision, uint64 deadline, bytes memory key)
        private view returns (bytes32) {
        return sha256(abi.encode("anchor-chat/recovery/v1", action, block.chainid, address(registry),
            ALICE, keyVersion, revision, deadline, key));
    }
}
