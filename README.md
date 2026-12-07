# hyquard-vault

A dual-key vault for EVM chains. A withdrawal needs two signatures:

1. the owner's normal wallet (ECDSA), as the sender of the transaction, and
2. a hash-based one-time signature (Winternitz, w=16, keccak256).

Hash-based signatures do not fall to Shor's algorithm. So a stolen wallet key, or a key that a quantum computer calculates from an on-chain public key, cannot move the funds alone.

**Status: prototype. Not audited.** Do not put funds in it that you cannot lose.

## How it works

- At setup, you make a tree of 2^height one-time keys from a secret and a public seed. The vault stores only the Merkle root, the seed and the height.
- To withdraw, you sign a digest with one leaf of the tree. The digest is `keccak256(abi.encode("HYQ_WITHDRAW_V1", chainid, vault, leaf, token, to, amount))`, so the signature works for one chain, one vault, one recipient, one token and one amount only.
- The contract rebuilds the one-time public key from the signature, hashes it into a leaf, checks the Merkle proof against the root and marks the leaf as used. Each leaf works once.

### Withdrawal delay and guardian (v0.2.0)

- Make the vault with `createGuarded(root, seed, height, delay, guardian)` to add a delay of up to 30 days.
- A delayed vault rejects `withdraw`. The owner calls `queue` with the same two signatures. The vault checks both keys and uses the leaf at once, then pays out with `execute` after the delay.
- The guardian (or the owner) can `cancel` a queued withdrawal. The guardian cannot queue, execute or rotate, so it cannot move funds.
- Why: if a thief gets both the wallet and the one-time key secret, you still have the delay to stop each withdrawal.
- The guardian can block withdrawals by cancelling each one. Pick an account that you control, for example a second hardware wallet or a Safe.

### Key tree rotation (v0.2.0)

- When a tree runs low, call `rotate(newRoot, newSeed, newHeight, leaf, sig, proof)`. It needs the owner and one leaf of the current tree.
- The leaf signs `keccak256(abi.encode("HYQ_ROTATE_V1", chainid, vault, currentRoot, leaf, newRoot, newSeed, newHeight))`. A withdrawal signature cannot rotate the tree, and a rotation signature cannot withdraw.
- Used leaves are stored per root. A rotation back to an old root does not open the leaves that were already used under it.
- The withdrawal digest is the same as in v0.1.0, so the v0.1.0 signer still works.

| File | What it is |
|---|---|
| `src/HyquardVault.sol` | The vault (native coin and ERC-20, optional delay + guardian, key tree rotation) and `HyquardVaultFactory` (the caller becomes the owner). |
| `test/HyquardVault.t.sol` | 17 Foundry tests. The reference signer in the test is written apart from the verifier. |
| `sdk/wots.mjs` | Key tree, Merkle proof and signing in JavaScript, a second independent implementation. |
| `sdk/e2e.mjs` | Factory, vault, deposit, 3 JS-signed withdrawals, a replay attempt, a rotation and a delayed vault with a guardian, on any anvil node. |

## Run it

```sh
git clone --recursive https://github.com/hyquard/hyquard-vault && cd hyquard-vault
forge test -vv

# end to end against a local node (CI does this on every push)
anvil --port 8545 &
cd sdk && pnpm install && HEIGHT=4 node e2e.mjs http://127.0.0.1:8545

# or against a mainnet fork
anvil --fork-url https://rpc.hyperliquid.xyz/evm --port 8545 &   # also https://rpc.elysium.kinetiq.xyz, https://robinhood.drpc.org
```

`HEIGHT` sets the tree size (default 10, so 1,024 one-time keys).

## Results (v0.2.0, 2026-12-07)

| | |
|---|---|
| Unit tests | 17 of 17 pass: the 9 v0.1.0 tests plus queue and execute, guardian cancel, guardian cannot move funds, no queue without a delay, no guardian without a delay, rotation (new tree works, old tree fails), rotation back to an old root keeps used leaves, tampered rotation |
| Mainnet forks (2026-12-07) | HyperEVM 999 and Elysium 99901: factory, vault, deposit, 3 JS-signed withdrawals, replay rejected, rotation, a withdrawal with the new tree, old tree rejected, delayed vault (early execute rejected, execute after the delay, guardian cancel). v0.1.0 also passed on Robinhood Chain 4663 |
| Withdraw gas (receipt, height 6) | 196,890 to 249,544 on the 2 forks |
| Rotate gas (receipt) | 198,627 to 202,923 |
| Withdraw execution gas (height 20) | about 268,700 |
| Vault create gas | 1,297,658 (v0.1.0: 682,634; the root, seed and height are now storage so they can rotate) |
| JS keygen, 1,024 keys | 8.8 s (Node, @noble/hashes) |

## Limits

- Not audited.
- One tree gives 2^height withdrawals and rotations. Height 10 takes seconds to make in JS; height 20 takes hours. Keep one leaf free to rotate to a new tree.
- A rotation is not delayed. A thief with both keys can rotate, but each withdrawal from the new tree still waits for the delay and the guardian can cancel it.
- A lost secret means locked funds. There is no recovery path, because each recovery path is also an attack path.
- Gas changes with the digest (the WOTS chain lengths). We sampled it (256 fuzz runs and 3 fork transactions); the worst case is not measured.
- The vault protects only the funds inside it.

## Links

- Website: https://hyquard.com
- App: https://dapp.hyquard.com (the vault key lab runs the same scheme in your browser)
- Docs: https://docs.hyquard.com

## License

Apache-2.0
