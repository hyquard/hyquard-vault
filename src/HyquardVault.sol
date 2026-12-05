// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title HyquardVault
/// @notice Dual-key vault: every withdrawal needs (1) a tx from the owner's ECDSA wallet and
///         (2) a hash-based one-time signature (Winternitz, w=16, keccak256) from a Merkle tree
///         of one-time keys committed at deployment. Hash-based signatures are not broken by
///         Shor's algorithm, so a stolen or quantum-recovered ECDSA key alone cannot move funds.
/// @dev    WOTS parameters: n = 32 bytes, w = 16, len1 = 64, len2 = 3, len = 67.
///         Chain hash F(x) = keccak256(pubSeed || adrs || x), adrs = leaf << 16 | chain << 8 | step.
///         Leaf = keccak256(pk[0] || ... || pk[66]); node = keccak256(left || right).
contract HyquardVault {
    uint256 internal constant LEN = 67;
    uint256 internal constant W1 = 15; // w - 1

    address public immutable owner;
    bytes32 public immutable root;
    bytes32 public immutable pubSeed;
    uint256 public immutable height;

    mapping(uint256 => uint256) private usedBitmap;

    event Withdrawn(uint256 indexed leaf, address indexed token, address indexed to, uint256 amount);

    error NotOwner();
    error BadLeaf();
    error LeafUsed();
    error BadSignature();
    error TransferFailed();

    constructor(address owner_, bytes32 root_, bytes32 pubSeed_, uint256 height_) {
        require(owner_ != address(0) && height_ > 0 && height_ <= 32, "bad params");
        owner = owner_;
        root = root_;
        pubSeed = pubSeed_;
        height = height_;
    }

    receive() external payable {}

    function isUsed(uint256 leaf) public view returns (bool) {
        return usedBitmap[leaf >> 8] & (1 << (leaf & 0xff)) != 0;
    }

    /// @notice The 32-byte message a withdrawal's one-time key must sign.
    function digest(uint256 leaf, address token, address to, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode("HYQ_WITHDRAW_V1", block.chainid, address(this), leaf, token, to, amount));
    }

    /// @param token address(0) for the native token (HYPE on HyperEVM), else an ERC-20.
    /// @param sig   67 WOTS chain values for `digest(leaf, token, to, amount)`.
    /// @param proof Merkle siblings from leaf to root, length == height.
    function withdraw(
        address token,
        address to,
        uint256 amount,
        uint256 leaf,
        bytes32[67] calldata sig,
        bytes32[] calldata proof
    ) external {
        if (msg.sender != owner) revert NotOwner();
        if (proof.length != height || leaf >> height != 0) revert BadLeaf();
        if (isUsed(leaf)) revert LeafUsed();

        bytes32 node = _wotsLeaf(digest(leaf, token, to, amount), leaf, sig);
        uint256 idx = leaf;
        for (uint256 i; i < proof.length; ++i) {
            node = idx & 1 == 0
                ? keccak256(abi.encodePacked(node, proof[i]))
                : keccak256(abi.encodePacked(proof[i], node));
            idx >>= 1;
        }
        if (node != root) revert BadSignature();

        usedBitmap[leaf >> 8] |= 1 << (leaf & 0xff); // effects before the external call
        emit Withdrawn(leaf, token, to, amount);

        bool ok;
        bytes memory ret;
        if (token == address(0)) {
            (ok, ret) = to.call{value: amount}("");
        } else {
            (ok, ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
            ok = ok && (ret.length == 0 || abi.decode(ret, (bool))) && token.code.length > 0;
        }
        if (!ok) revert TransferFailed();
    }

    /// @dev Completes every chain to its end (step 15) and compresses the 67 public values.
    function _wotsLeaf(bytes32 m, uint256 leaf, bytes32[67] calldata sig) internal view returns (bytes32) {
        bytes32[67] memory pk;
        bytes32 seed = pubSeed;
        uint256 csum;
        for (uint256 i; i < 64; ++i) {
            uint256 d = (uint256(m) >> (252 - 4 * i)) & 15;
            csum += W1 - d;
            pk[i] = _chain(sig[i], seed, (leaf << 16) | (i << 8), d);
        }
        // checksum <= 64 * 15 = 960 fits in 3 base-16 digits
        pk[64] = _chain(sig[64], seed, (leaf << 16) | (64 << 8), (csum >> 8) & 15);
        pk[65] = _chain(sig[65], seed, (leaf << 16) | (65 << 8), (csum >> 4) & 15);
        pk[66] = _chain(sig[66], seed, (leaf << 16) | (66 << 8), csum & 15);
        return keccak256(abi.encodePacked(pk));
    }

    /// @dev Applies F from step `start` up to step 15.
    function _chain(bytes32 x, bytes32 seed, uint256 adrsBase, uint256 start) internal pure returns (bytes32 r) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, seed)
            r := x
            for { let j := start } lt(j, 15) { j := add(j, 1) } {
                mstore(add(ptr, 0x20), or(adrsBase, j))
                mstore(add(ptr, 0x40), r)
                r := keccak256(ptr, 0x60)
            }
        }
    }
}

/// @notice Anyone deploys their own vault; the caller becomes the ECDSA owner.
contract HyquardVaultFactory {
    event VaultCreated(address indexed owner, address vault, bytes32 root, uint256 height);

    function create(bytes32 root, bytes32 pubSeed, uint256 height) external returns (HyquardVault v) {
        v = new HyquardVault(msg.sender, root, pubSeed, height);
        emit VaultCreated(msg.sender, address(v), root, height);
    }
}
