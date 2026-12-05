// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {HyquardVault, HyquardVaultFactory} from "../src/HyquardVault.sol";

contract MockToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 a) external { balanceOf[to] += a; }
    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// Independent reference signer: plain abi.encodePacked, no assembly, so it does not share code with the verifier.
library Wots {
    function F(bytes32 seed, uint256 leaf, uint256 i, uint256 j, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, bytes32((leaf << 16) | (i << 8) | j), x));
    }

    function sk(bytes32 secret, uint256 leaf, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("HYQ_SK", secret, leaf, i));
    }

    function chain(bytes32 seed, uint256 leaf, uint256 i, bytes32 x, uint256 from, uint256 to) internal pure returns (bytes32) {
        for (uint256 j = from; j < to; j++) x = F(seed, leaf, i, j, x);
        return x;
    }

    function digits(bytes32 m) internal pure returns (uint256[67] memory d) {
        uint256 c;
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(m[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 15;
        }
        for (uint256 i = 0; i < 64; i++) c += 15 - d[i];
        d[64] = c >> 8;
        d[65] = (c >> 4) & 15;
        d[66] = c & 15;
    }

    function leafHash(bytes32 secret, bytes32 seed, uint256 leaf) internal pure returns (bytes32) {
        bytes memory buf;
        for (uint256 i = 0; i < 67; i++) buf = abi.encodePacked(buf, chain(seed, leaf, i, sk(secret, leaf, i), 0, 15));
        return keccak256(buf);
    }

    function sign(bytes32 secret, bytes32 seed, uint256 leaf, bytes32 m) internal pure returns (bytes32[67] memory s) {
        uint256[67] memory d = digits(m);
        for (uint256 i = 0; i < 67; i++) s[i] = chain(seed, leaf, i, sk(secret, leaf, i), 0, d[i]);
    }
}

contract HyquardVaultTest is Test {
    bytes32 constant SECRET = keccak256("test secret");
    bytes32 constant SEED = keccak256("public seed");
    uint256 constant H = 3; // 8 one-time keys, full tree built in the test

    address owner = makeAddr("owner");
    address bob = makeAddr("bob");
    HyquardVault vault;
    MockToken token;
    bytes32[8] leaves;

    function setUp() public {
        for (uint256 i = 0; i < 8; i++) leaves[i] = Wots.leafHash(SECRET, SEED, i);
        HyquardVaultFactory factory = new HyquardVaultFactory();
        vm.prank(owner);
        vault = factory.create(_root(), SEED, H);
        assertEq(vault.owner(), owner);
        vm.deal(address(vault), 10 ether);
        token = new MockToken();
        token.mint(address(vault), 1000e6);
    }

    function _root() internal view returns (bytes32) {
        bytes32[] memory lvl = new bytes32[](8);
        for (uint256 i = 0; i < 8; i++) lvl[i] = leaves[i];
        for (uint256 n = 8; n > 1; n /= 2)
            for (uint256 i = 0; i < n / 2; i++) lvl[i] = keccak256(abi.encodePacked(lvl[2 * i], lvl[2 * i + 1]));
        return lvl[0];
    }

    function _proof(uint256 leaf) internal view returns (bytes32[] memory p) {
        p = new bytes32[](H);
        bytes32[] memory lvl = new bytes32[](8);
        for (uint256 i = 0; i < 8; i++) lvl[i] = leaves[i];
        uint256 idx = leaf;
        for (uint256 n = 8; n > 1; n /= 2) {
            p[H - _log2(n)] = lvl[idx ^ 1];
            for (uint256 i = 0; i < n / 2; i++) lvl[i] = keccak256(abi.encodePacked(lvl[2 * i], lvl[2 * i + 1]));
            idx /= 2;
        }
    }

    function _log2(uint256 n) internal pure returns (uint256 r) { while (n > 1) { n /= 2; r++; } }

    function _sig(uint256 leaf, address tok, address to, uint256 amt) internal view returns (bytes32[67] memory) {
        return Wots.sign(SECRET, SEED, leaf, vault.digest(leaf, tok, to, amt));
    }

    function test_withdrawNative() public {
        bytes32[67] memory s = _sig(5, address(0), bob, 1 ether);
        vm.prank(owner);
        vault.withdraw(address(0), bob, 1 ether, 5, s, _proof(5));
        assertEq(bob.balance, 1 ether);
        assertTrue(vault.isUsed(5));
    }

    function test_withdrawToken() public {
        bytes32[67] memory s = _sig(2, address(token), bob, 250e6);
        vm.prank(owner);
        vault.withdraw(address(token), bob, 250e6, 2, s, _proof(2));
        assertEq(token.balanceOf(bob), 250e6);
    }

    function test_everyLeafWorksOnce() public {
        for (uint256 l = 0; l < 8; l++) {
            bytes32[67] memory s = _sig(l, address(0), bob, 0.1 ether);
            vm.prank(owner);
            vault.withdraw(address(0), bob, 0.1 ether, l, s, _proof(l));
        }
        assertEq(bob.balance, 0.8 ether);
    }

    function test_revert_notOwner() public {
        bytes32[67] memory s = _sig(0, address(0), bob, 1 ether);
        bytes32[] memory p = _proof(0);
        vm.prank(bob); // stolen hash signature but wrong ECDSA wallet
        vm.expectRevert(HyquardVault.NotOwner.selector);
        vault.withdraw(address(0), bob, 1 ether, 0, s, p);
    }

    function test_revert_reuseLeaf() public {
        bytes32[67] memory s = _sig(1, address(0), bob, 1 ether);
        bytes32[] memory p = _proof(1);
        vm.startPrank(owner);
        vault.withdraw(address(0), bob, 1 ether, 1, s, p);
        vm.expectRevert(HyquardVault.LeafUsed.selector);
        vault.withdraw(address(0), bob, 1 ether, 1, s, p);
    }

    /// Owner key compromised (today's theft or a future quantum attacker): signature for one
    /// recipient/amount cannot be redirected or enlarged.
    function test_revert_tamperedRecipientOrAmount() public {
        bytes32[67] memory s = _sig(3, address(0), bob, 1 ether);
        bytes32[] memory p = _proof(3);
        vm.startPrank(owner);
        vm.expectRevert(HyquardVault.BadSignature.selector);
        vault.withdraw(address(0), owner, 1 ether, 3, s, p);
        vm.expectRevert(HyquardVault.BadSignature.selector);
        vault.withdraw(address(0), bob, 2 ether, 3, s, p);
        vm.expectRevert(HyquardVault.BadSignature.selector);
        vault.withdraw(address(token), bob, 1 ether, 3, s, p);
    }

    /// Forgery by advancing chains: pushing any digit forward breaks the checksum.
    function test_revert_advancedChain() public {
        bytes32[67] memory s = _sig(4, address(0), bob, 1 ether);
        uint256[67] memory d = Wots.digits(vault.digest(4, address(0), bob, 1 ether));
        uint256 i;
        while (d[i] == 15) i++; // first chain that can still be advanced
        s[i] = Wots.F(SEED, 4, i, d[i], s[i]); // honest next step: what an attacker can compute from a public sig
        bytes32[] memory p = _proof(4);
        vm.prank(owner);
        vm.expectRevert(HyquardVault.BadSignature.selector);
        vault.withdraw(address(0), bob, 1 ether, 4, s, p);
    }

    function test_revert_wrongLeafIndexOrProof() public {
        bytes32[67] memory s = _sig(6, address(0), bob, 1 ether);
        bytes32[] memory p = _proof(6);
        vm.startPrank(owner);
        vm.expectRevert(HyquardVault.BadSignature.selector);
        vault.withdraw(address(0), bob, 1 ether, 7, s, p); // signature for 6 claimed as 7
        vm.expectRevert(HyquardVault.BadLeaf.selector);
        vault.withdraw(address(0), bob, 1 ether, 8, s, p); // outside the tree
        bytes32[] memory short = new bytes32[](2);
        vm.expectRevert(HyquardVault.BadLeaf.selector);
        vault.withdraw(address(0), bob, 1 ether, 6, s, short);
    }

    /// Gas for a production-sized tree (2^20 = 1,048,576 withdrawals). Siblings are random:
    /// the root is rebuilt from leaf 0 + proof, which is all the verifier sees.
    function test_gas_height20(uint256 amount) public {
        amount = bound(amount, 1, 1 ether);
        bytes32 seed = SEED;
        bytes32 node = Wots.leafHash(SECRET, seed, 0);
        bytes32[] memory p = new bytes32[](20);
        for (uint256 i = 0; i < 20; i++) {
            p[i] = keccak256(abi.encode("sib", i));
            node = keccak256(abi.encodePacked(node, p[i]));
        }
        vm.prank(owner);
        HyquardVault big = new HyquardVault(owner, node, seed, 20);
        vm.deal(address(big), 1 ether);
        bytes32[67] memory s = Wots.sign(SECRET, seed, 0, big.digest(0, address(0), bob, amount));
        vm.prank(owner);
        uint256 g = gasleft();
        big.withdraw(address(0), bob, amount, 0, s, p);
        g -= gasleft();
        assertLt(g, 3_000_000); // HyperEVM small-block gas limit (eth_getBlockByNumber latest, 2026-12-03)
        emit log_named_uint("withdraw exec gas (h=20)", g);
    }
}
