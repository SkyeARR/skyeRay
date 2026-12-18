import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  NATIVE_MINT,
  TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction,
  createSyncNativeInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";

const RPC = "https://api.devnet.solana.com";
const WHIRLPOOL = new PublicKey("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc");
const MEMO = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const connection = new Connection(RPC, "confirmed");
const SWAP_DISC = createHash("sha256").update("global:swap").digest().subarray(0, 8);
const MIN_SQRT = 4295048016n;
const MAX_SQRT = 79226673515401279992447579055n;

function loadSender() {
  const der = execSync("openssl pkey -in /tmp/testnets/solana.pem -outform DER");
  const seed = der.subarray(der.length - 32);
  const key = Keypair.fromSeed(seed);
  if (key.publicKey.toBase58() !== "yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz") {
    throw new Error(`devnet key is ${key.publicKey.toBase58()}`);
  }
  return key;
}

function u64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}
function u128(n) {
  const b = Buffer.alloc(16);
  let x = BigInt(n);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
}
function readU16(b, o) { return b.readUInt16LE(o); }
function readI32(b, o) { return b.readInt32LE(o); }
function readU128(b, o) {
  let x = 0n;
  for (let i = 15; i >= 0; i--) x = (x << 8n) + BigInt(b[o + i]);
  return x;
}

function arrayStart(tick, spacing) {
  const span = spacing * 88;
  let start = Math.trunc(tick / span);
  if (tick < 0 && tick % span !== 0) start -= 1;
  return start * span;
}
function tickArray(pool, start) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("tick_array"), pool.toBuffer(), Buffer.from(String(start))],
    WHIRLPOOL,
  )[0];
}
function oracle(pool) {
  return PublicKey.findProgramAddressSync([Buffer.from("oracle"), pool.toBuffer()], WHIRLPOOL)[0];
}

async function loadPool(address) {
  const key = new PublicKey(address);
  const info = await connection.getAccountInfo(key);
  if (!info) throw new Error(`missing pool ${address}`);
  const d = info.data;
  return {
    key,
    spacing: readU16(d, 41),
    fee: readU16(d, 45),
    sqrt: readU128(d, 65),
    tick: readI32(d, 81),
    mintA: new PublicKey(d.subarray(101, 133)),
    vaultA: new PublicKey(d.subarray(133, 165)),
    mintB: new PublicKey(d.subarray(181, 213)),
    vaultB: new PublicKey(d.subarray(213, 245)),
  };
}

function quoteB(amountA, sqrt, fee) {
  const net = amountA - (amountA * BigInt(fee)) / 1_000_000n;
  return (net * sqrt * sqrt) / (1n << 128n);
}
function quoteA(amountB, sqrt, fee) {
  const net = amountB - (amountB * BigInt(fee)) / 1_000_000n;
  return (net * (1n << 128n)) / (sqrt * sqrt);
}

function swapIx(pool, owner, ataA, ataB, amount, minOut, aToB, arrays) {
  const data = Buffer.concat([
    SWAP_DISC,
    u64(amount),
    u64(minOut),
    u128(aToB ? MIN_SQRT : MAX_SQRT),
    Buffer.from([1, aToB ? 1 : 0]),
  ]);
  const keys = [
    { pubkey: TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: owner, isSigner: true, isWritable: false },
    { pubkey: pool.key, isSigner: false, isWritable: true },
    { pubkey: ataA, isSigner: false, isWritable: true },
    { pubkey: pool.vaultA, isSigner: false, isWritable: true },
    { pubkey: ataB, isSigner: false, isWritable: true },
    { pubkey: pool.vaultB, isSigner: false, isWritable: true },
    { pubkey: arrays[0], isSigner: false, isWritable: true },
    { pubkey: arrays[1], isSigner: false, isWritable: true },
    { pubkey: arrays[2], isSigner: false, isWritable: true },
    { pubkey: oracle(pool.key), isSigner: false, isWritable: false },
  ];
  return new TransactionInstruction({ programId: WHIRLPOOL, keys, data });
}

function arraysFor(pool, aToB) {
  const span = pool.spacing * 88;
  const first = arrayStart(pool.tick, pool.spacing);
  const starts = aToB ? [first, first - span, first - 2 * span] : [first, first + span, first + 2 * span];
  return starts.map((start) => tickArray(pool.key, start));
}

async function send(owner, ixs) {
  const tx = new Transaction().add(
    new TransactionInstruction({
      programId: new PublicKey("ComputeBudget111111111111111111111111111111"),
      keys: [],
      data: Buffer.concat([Buffer.from([2]), (() => { const b = Buffer.alloc(4); b.writeUInt32LE(400000); return b; })()]),
    }),
    ...ixs,
  );
  tx.feePayer = owner.publicKey;
  const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
  tx.recentBlockhash = blockhash;
  tx.sign(owner);
  const sig = await connection.sendRawTransaction(tx.serialize(), { skipPreflight: false });
  const status = await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
  if (status.value.err) throw new Error(`${sig} ${JSON.stringify(status.value.err)}`);
  return sig;
}

async function arb(owner, highAddr, lowAddr, lamportsIn) {
  const high = await loadPool(highAddr);
  const low = await loadPool(lowAddr);
  if (!high.mintA.equals(NATIVE_MINT) || !low.mintA.equals(NATIVE_MINT) || !high.mintB.equals(low.mintB)) {
    throw new Error("pools are not the same SOL pair");
  }
  const amount = BigInt(lamportsIn);
  const tokenOut = quoteB(amount, high.sqrt, high.fee);
  const solBack = quoteA(tokenOut, low.sqrt, low.fee);
  const allIn = amount + 10_000n;
  const clears = solBack * 100n >= allIn * 110n;
  console.log(JSON.stringify({
    high: highAddr, low: lowAddr, mintB: high.mintB.toBase58(),
    amount: amount.toString(), quoteToken: tokenOut.toString(), quoteSol: solBack.toString(),
    clears,
  }));
  if (!clears) throw new Error("10% gate held");
  const ataA = getAssociatedTokenAddressSync(NATIVE_MINT, owner.publicKey);
  const ataB = getAssociatedTokenAddressSync(high.mintB, owner.publicKey);
  const setup = [
    createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, ataA, owner.publicKey, NATIVE_MINT),
    createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, ataB, owner.publicKey, high.mintB),
    SystemProgram.transfer({ fromPubkey: owner.publicKey, toPubkey: ataA, lamports: lamportsIn }),
    createSyncNativeInstruction(ataA),
  ];
  const buySig = await send(owner, [
    ...setup,
    swapIx(high, owner.publicKey, ataA, ataB, amount, 1n, true, arraysFor(high, true)),
    new TransactionInstruction({
      programId: MEMO,
      keys: [],
      data: Buffer.from(`skye-arb-buy ${lowAddr}`),
    }),
  ]);
  const mid = await connection.getTokenAccountBalance(ataB);
  const got = BigInt(mid.value.amount);
  if (got === 0n) throw new Error("buy returned no tokens");
  const sellSig = await send(owner, [
    swapIx(low, owner.publicKey, ataA, ataB, got, 1n, false, arraysFor(low, false)),
    new TransactionInstruction({
      programId: MEMO,
      keys: [],
      data: Buffer.from(`skye-arb-sell ${highAddr}`),
    }),
  ]);
  const after = await connection.getTokenAccountBalance(ataA);
  const solLeft = BigInt(after.value.amount);
  console.log(JSON.stringify({
    buySig, sellSig, tokenGot: got.toString(), wsolAfter: solLeft.toString(),
    proven: solLeft * 100n >= amount * 110n,
  }));
  return { buySig, sellSig, amount: amount.toString(), solLeft: solLeft.toString(), mintB: high.mintB.toBase58() };
}

const owner = loadSender();
const pairs = [
  ["Dj58GQgfDz6TzNE6dA5mtVtLb5hWv714YFz53ecoxbRn", "CFiGRMCLK1RbMRqt8s14TdfpQuueQdr3oVmZHsscqBQ4", 50_000],
  ["Fk7LJVF5T4v5PtkcyYcF8Q4sZDeSzKTn8hXLB6Kcvs2i", "2vmHdB1qZETzvC4SPXMEXKbZGon8vjFyB8ECUwcYhtP4", 50_000],
];
const done = [];
for (const [high, low, amount] of pairs) {
  try {
    done.push(await arb(owner, high, low, amount));
  } catch (err) {
    console.error("pair failed", high, err.message || err);
  }
}
console.log("DONE", JSON.stringify(done));
if (done.length < 2) process.exit(1);
