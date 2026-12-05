# Changelog

## v0.1.0 · 2026-12-05

- First public release. Prototype, not audited.
- `HyquardVault`: a withdrawal needs the owner's wallet (ECDSA) and a Winternitz one-time signature (w=16, keccak256, 67 chains). Each one-time key works once. The keys are leaves of a Merkle tree; the vault stores only the root.
- The signed digest binds the chain id, the vault address, the leaf, the token, the recipient and the amount.
- `HyquardVaultFactory`: deploys one vault per owner with a root, a public seed and a tree height.
- 9 Foundry tests with a reference signer written apart from the verifier: native and ERC-20 withdrawals, every leaf once, not-owner, reuse, tampered recipient, amount and token, a forged chain value, a bad Merkle proof.
- `sdk/wots.mjs`: key tree, Merkle proof and signing in JavaScript (a second, independent implementation). `sdk/e2e.mjs` runs factory, vault, deposit, 3 withdrawals and a replay on any anvil node. CI runs it on a local anvil; it also passed on mainnet forks of HyperEVM, Elysium and Robinhood Chain.
