// End-to-end on any anvil node (or a mainnet fork): factory deploy -> vault -> deposit ->
// JS-signed withdrawals -> replay -> key tree rotation -> delayed vault with a guardian.
// Usage: node e2e.mjs http://127.0.0.1:8545
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createTestClient, createWalletClient, createPublicClient, http, parseEther, publicActions, decodeEventLog } from "viem";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { buildTree, proof, sign } from "./wots.mjs";

const rpc = process.argv[2] ?? "http://127.0.0.1:8545";
const HEIGHT = Number(process.env.HEIGHT ?? 10);
const art = (n) => JSON.parse(readFileSync(new URL(`../out/HyquardVault.sol/${n}.json`, import.meta.url)));
const Factory = art("HyquardVaultFactory"), Vault = art("HyquardVault");

const pub = createPublicClient({ transport: http(rpc) });
const chainId = await pub.getChainId();
const chain = { id: chainId, name: "hyperevm-fork", nativeCurrency: { name: "HYPE", symbol: "HYPE", decimals: 18 }, rpcUrls: { default: { http: [rpc] } } };
const owner = privateKeyToAccount(generatePrivateKey()); // fresh EOA, no 7702 code
const test = createTestClient({ mode: "anvil", chain, transport: http(rpc) });
await test.setBalance({ address: owner.address, value: parseEther("100") });
const w = createWalletClient({ account: owner, chain, transport: http(rpc) }).extend(publicActions);

const t0 = Date.now();
const secret = "0x" + randomBytes(32).toString("hex"), seed = "0x" + randomBytes(32).toString("hex");
const tree = buildTree(secret, seed, HEIGHT);
console.log(`keygen: ${2 ** HEIGHT} one-time keys in ${((Date.now() - t0) / 1000).toFixed(1)}s, root ${tree.root}`);

const fHash = await w.deployContract({ abi: Factory.abi, bytecode: Factory.bytecode.object });
const factory = (await w.waitForTransactionReceipt({ hash: fHash })).contractAddress;
const cHash = await w.writeContract({ address: factory, abi: Factory.abi, functionName: "create", args: [tree.root, seed, BigInt(HEIGHT)] });
const cRcpt = await w.waitForTransactionReceipt({ hash: cHash });
const vault = cRcpt.logs.map((l) => { try { return decodeEventLog({ abi: Factory.abi, ...l }); } catch { return null; } }).find(Boolean).args.vault;
console.log(`chainId ${chainId} · factory ${factory} · vault ${vault} · create gas ${cRcpt.gasUsed}`);

await w.waitForTransactionReceipt({ hash: await w.sendTransaction({ to: vault, value: parseEther("5") }) });

const to = privateKeyToAccount(generatePrivateKey()).address;
const results = [];
for (const leaf of [0, 1, 2 ** HEIGHT - 1]) {
  const amount = parseEther("0.5");
  const digest = await w.readContract({ address: vault, abi: Vault.abi, functionName: "digest", args: [BigInt(leaf), "0x0000000000000000000000000000000000000000", to, amount] });
  const sig = sign(secret, seed, leaf, digest);
  const hash = await w.writeContract({ address: vault, abi: Vault.abi, functionName: "withdraw", args: ["0x0000000000000000000000000000000000000000", to, amount, BigInt(leaf), sig, proof(tree, leaf)] });
  const r = await w.waitForTransactionReceipt({ hash });
  results.push(Number(r.gasUsed));
  console.log(`withdraw leaf ${leaf}: status ${r.status}, gasUsed ${r.gasUsed}`);
}
// replay of a used leaf must fail
try {
  const digest = await w.readContract({ address: vault, abi: Vault.abi, functionName: "digest", args: [0n, "0x0000000000000000000000000000000000000000", to, 1n] });
  await w.simulateContract({ address: vault, abi: Vault.abi, functionName: "withdraw", args: ["0x0000000000000000000000000000000000000000", to, 1n, 0n, sign(secret, seed, 0, digest), proof(tree, 0)] });
  throw new Error("replay was accepted");
} catch (e) { if (e.message === "replay was accepted") throw e; console.log("replay of leaf 0: rejected (LeafUsed)"); }

const bal = await pub.getBalance({ address: to });
if (bal !== parseEther("1.5")) throw new Error(`recipient balance ${bal}`);
console.log(`recipient got ${Number(bal) / 1e18} native · max withdraw gas ${Math.max(...results)} of 3,000,000 small-block limit`);

// v0.2: rotate to a fresh tree with one leaf of the current tree, then withdraw with the new tree
const ZERO = "0x0000000000000000000000000000000000000000";
const call = async (fn, args) => (await w.waitForTransactionReceipt({ hash: await w.writeContract({ address: vault, abi: Vault.abi, functionName: fn, args }) }));
const secret2 = "0x" + randomBytes(32).toString("hex"), seed2 = "0x" + randomBytes(32).toString("hex");
const tree2 = buildTree(secret2, seed2, 2);
const rLeaf = 3;
const rDigest = await w.readContract({ address: vault, abi: Vault.abi, functionName: "rotateDigest", args: [BigInt(rLeaf), tree2.root, seed2, 2n] });
const rot = await call("rotate", [tree2.root, seed2, 2n, BigInt(rLeaf), sign(secret, seed, rLeaf, rDigest), proof(tree, rLeaf)]);
if ((await w.readContract({ address: vault, abi: Vault.abi, functionName: "root" })) !== tree2.root) throw new Error("root did not rotate");
console.log(`rotate to a 4-key tree with leaf ${rLeaf}: status ${rot.status}, gasUsed ${rot.gasUsed}`);
const d2 = await w.readContract({ address: vault, abi: Vault.abi, functionName: "digest", args: [0n, ZERO, to, parseEther("0.25")] });
const w2 = await call("withdraw", [ZERO, to, parseEther("0.25"), 0n, sign(secret2, seed2, 0, d2), proof(tree2, 0)]);
console.log(`withdraw with the new tree, leaf 0: status ${w2.status}`);
try {
  const d = await w.readContract({ address: vault, abi: Vault.abi, functionName: "digest", args: [5n, ZERO, to, 1n] });
  await w.simulateContract({ address: vault, abi: Vault.abi, functionName: "withdraw", args: [ZERO, to, 1n, 5n, sign(secret, seed, 5, d), proof(tree, 5)] });
  throw new Error("old tree was accepted");
} catch (e) { if (e.message === "old tree was accepted") throw e; console.log("old tree after rotation: rejected"); }

// v0.2: delayed vault. Queue, execute after the delay; a second queue is cancelled by the guardian
const guardian = privateKeyToAccount(generatePrivateKey());
await test.setBalance({ address: guardian.address, value: parseEther("1") });
const DELAY = 3600n;
const gRcpt = await w.waitForTransactionReceipt({ hash: await w.writeContract({ address: factory, abi: Factory.abi, functionName: "createGuarded", args: [tree.root, seed, BigInt(HEIGHT), DELAY, guardian.address] }) });
const gv = gRcpt.logs.map((l) => { try { return decodeEventLog({ abi: Factory.abi, ...l }); } catch { return null; } }).find((e) => e?.eventName === "VaultCreated").args.vault;
await w.waitForTransactionReceipt({ hash: await w.sendTransaction({ to: gv, value: parseEther("2") }) });
const gcall = async (fn, args, account) => (await w.waitForTransactionReceipt({ hash: await w.writeContract({ address: gv, abi: Vault.abi, functionName: fn, args, ...(account ? { account } : {}) }) }));
const gq = async (leaf, amount) => {
  const d = await w.readContract({ address: gv, abi: Vault.abi, functionName: "digest", args: [BigInt(leaf), ZERO, to, amount] });
  const r = await gcall("queue", [ZERO, to, amount, BigInt(leaf), sign(secret, seed, leaf, d), proof(tree, leaf)]);
  return r.logs.map((l) => { try { return decodeEventLog({ abi: Vault.abi, ...l }); } catch { return null; } }).find((e) => e?.eventName === "Queued").args.id;
};
const before = await pub.getBalance({ address: to });
const id1 = await gq(0, parseEther("0.4"));
try { await w.simulateContract({ address: gv, abi: Vault.abi, functionName: "execute", args: [id1] }); throw new Error("early execute"); }
catch (e) { if (e.message === "early execute") throw e; console.log(`guarded vault ${gv}: execute before the ${DELAY}s delay rejected`); }
await test.increaseTime({ seconds: Number(DELAY) });
await test.mine({ blocks: 1 });
await gcall("execute", [id1]);
const id2 = await gq(1, parseEther("0.6"));
await gcall("cancel", [id2], guardian);
await test.increaseTime({ seconds: Number(DELAY) });
await test.mine({ blocks: 1 });
try { await w.simulateContract({ address: gv, abi: Vault.abi, functionName: "execute", args: [id2] }); throw new Error("cancelled execute"); }
catch (e) { if (e.message === "cancelled execute") throw e; }
const got = (await pub.getBalance({ address: to })) - before;
if (got !== parseEther("0.4")) throw new Error(`guarded payout ${got}`);
console.log("guarded vault: queue + execute after the delay paid 0.4; the guardian cancelled the second queue");
