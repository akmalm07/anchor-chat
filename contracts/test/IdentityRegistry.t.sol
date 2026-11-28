// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IdentityRegistry} from "../src/IdentityRegistry.sol";

contract IdentityRegistryTest {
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
}
