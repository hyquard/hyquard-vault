// Hyquard one-time keys: Winternitz (w=16, n=32, len=67) over keccak256 + Merkle tree.
// Must match src/HyquardVault.sol byte for byte.
import { keccak_256 } from "@noble/hashes/sha3";
import { concatBytes, hexToBytes, bytesToHex } from "@noble/hashes/utils";

const LEN = 67;
const k = (...parts) => keccak_256(concatBytes(...parts));
const u256 = (n) => hexToBytes(BigInt(n).toString(16).padStart(64, "0"));
const hex = (b) => "0x" + bytesToHex(b);
const bytes = (h) => hexToBytes(h.replace(/^0x/, ""));

// abi.encodePacked("HYQ_SK", secret, leaf, i)
const sk = (secret, leaf, i) => k(new TextEncoder().encode("HYQ_SK"), secret, u256(leaf), u256(i));

function chain(seed, leaf, i, x, from, to) {
  const base = (BigInt(leaf) << 16n) | (BigInt(i) << 8n);
  for (let j = from; j < to; j++) x = k(seed, u256(base | BigInt(j)), x);
  return x;
}

export function digits(digestHex) {
  const m = bytes(digestHex);
  const d = [];
  for (const b of m) d.push(b >> 4, b & 15);
  const c = d.reduce((s, v) => s + 15 - v, 0);
  d.push(c >> 8, (c >> 4) & 15, c & 15);
  return d;
}

export function leafHash(secret, seed, leaf) {
  const pk = [];
  for (let i = 0; i < LEN; i++) pk.push(chain(seed, leaf, i, sk(secret, leaf, i), 0, 15));
  return k(...pk);
}

/** Builds every level of the tree. levels[0] = leaves, levels[height] = [root]. */
export function buildTree(secretHex, seedHex, height) {
  const secret = bytes(secretHex), seed = bytes(seedHex);
  let lvl = Array.from({ length: 2 ** height }, (_, l) => leafHash(secret, seed, l));
  const levels = [lvl];
  while (lvl.length > 1) {
    const next = [];
    for (let i = 0; i < lvl.length; i += 2) next.push(k(lvl[i], lvl[i + 1]));
    levels.push((lvl = next));
  }
  return { root: hex(lvl[0]), levels };
}

export function proof(tree, leaf) {
  const p = [];
  for (let h = 0, idx = leaf; h < tree.levels.length - 1; h++, idx >>= 1) p.push(hex(tree.levels[h][idx ^ 1]));
  return p;
}

/** One-time signature. NEVER sign twice with the same leaf: the vault rejects reuse, but a second signature leaks key material. */
export function sign(secretHex, seedHex, leaf, digestHex) {
  const secret = bytes(secretHex), seed = bytes(seedHex);
  return digits(digestHex).map((d, i) => hex(chain(seed, leaf, i, sk(secret, leaf, i), 0, d)));
}
