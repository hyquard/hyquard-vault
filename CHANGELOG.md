# Changelog

## v0.2.0 · 2026-12-07

- Withdrawal delay: `HyquardVaultFactory.createGuarded(root, seed, height, delay, guardian)` makes a vault with a delay of up to 30 days. `queue` checks both keys and uses the leaf; `execute` pays out after the delay; `cancel` stops a queued withdrawal.
- Guardian: an optional account that can only cancel. It cannot queue, execute or rotate.
- Key tree rotation: `rotate(newRoot, newSeed, newHeight, leaf, sig, proof)` replaces the tree with the owner and one leaf of the current tree. New digest `HYQ_ROTATE_V1` binds the current root and the new tree.
- Used leaves are stored per root, so a rotation back to an old root cannot replay used leaves.
- No change to the withdrawal digest (`HYQ_WITHDRAW_V1`) or to `sdk/wots.mjs`. `create(root, seed, height)` makes the same no-delay vault as v0.1.0.
- The constructor has two new arguments (`delay`, `guardian`). Root, seed and height move from immutable to storage; create gas is now 1,297,658.
- 17 Foundry tests (8 new). `sdk/e2e.mjs` now also runs a rotation and a delayed vault with a guardian; it passed on mainnet forks of HyperEVM and Elysium.

## v0.1.0 · 2026-12-05

- First public release. Prototype, not audited.
- `HyquardVault`: a withdrawal needs the owner's wallet (ECDSA) and a Winternitz one-time signature (w=16, keccak256, 67 chains). Each one-time key works once. The keys are leaves of a Merkle tree; the vault stores only the root.
- The signed digest binds the chain id, the vault address, the leaf, the token, the recipient and the amount.
- `HyquardVaultFactory`: deploys one vault per owner with a root, a public seed and a tree height.
- 9 Foundry tests with a reference signer written apart from the verifier: native and ERC-20 withdrawals, every leaf once, not-owner, reuse, tampered recipient, amount and token, a forged chain value, a bad Merkle proof.
- `sdk/wots.mjs`: key tree, Merkle proof and signing in JavaScript (a second, independent implementation). `sdk/e2e.mjs` runs factory, vault, deposit, 3 withdrawals and a replay on any anvil node. CI runs it on a local anvil; it also passed on mainnet forks of HyperEVM, Elysium and Robinhood Chain.
