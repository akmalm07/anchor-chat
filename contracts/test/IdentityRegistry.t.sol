// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IdentityRegistry} from "../src/IdentityRegistry.sol";

interface Vm {
    function signP256(uint256 privateKey, bytes32 digest) external pure returns (bytes32, bytes32);
}

contract IdentityRegistryTest {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    IdentityRegistry private registry;
    bytes32 private constant ALICE = keccak256("alice");
    bytes private constant KEY =
        hex"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    function setUp() public {
        registry = new IdentityRegistry();
    }

    function testRegisterAndRotate() public {
        registry.registerMasterKey(ALICE, KEY);
        IdentityRegistry.Identity memory identity = registry.getIdentity(ALICE);
        require(identity.owner == address(this) && identity.keyVersion == 1);
        require(keccak256(identity.masterPubKey) == keccak256(KEY));
        registry.rotateMasterKey(ALICE, KEY);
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
        (bool ok, bytes memory result) = address(registry).call(abi.encodeCall(registry.rotateMasterKey, (ALICE, KEY)));
        require(!ok && keccak256(result) == keccak256(abi.encodeWithSelector(IdentityRegistry.Unauthorized.selector)));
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
        registry.rotateMasterKey(ALICE, KEY);
        (, list) = registry.getAccount(ALICE);
        require(list.version == 0 && list.entries.length == 0);
    }
}
