// End-to-end on a local fork of HyperEVM mainnet: factory deploy -> vault -> deposit HYPE ->
// JS-signed withdrawal -> real receipt gas. Usage: node e2e.mjs http://127.0.0.1:8545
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
console.log(`recipient got ${Number(bal) / 1e18} HYPE · max withdraw gas ${Math.max(...results)} of 3,000,000 small-block limit`);
