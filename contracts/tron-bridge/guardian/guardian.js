#!/usr/bin/env node
// RJ Chain ⇄ TRON bridge guardian (prototype, Nile testnet). Every guardian runs its own copy with
// its own keys; nobody trusts anybody else's copy.
//
//   RJ → TRON  watch FINAL RJ blocks for TransferMemo to the bridge multisig wallet with memo
//              "TRON:<base58 address>", sign the mint message (ECDSA, the key in the TRON bridge's
//              guardian list) and write the attestation to OUT/attest-<rjTx>.json. A relayer
//              collects `threshold` attestations and calls RJBridge.mint (tronweb / TronBox).
//   TRON → RJ  watch solid BurnedForRJ events of the bridge contract; for each burn pay the RJ
//              address from the bridge multisig wallet: the first guardian proposes (reference
//              "tron:<burnId>" – RJ Chain refuses a second payout with this reference), the others
//              approve after checking the proposal matches the burn exactly.
//
// Config (environment):
//   RJ_RPC            RJ node, e.g. http://127.0.0.1:8545
//   RJ_BRIDGE_WALLET  the bridge's multisig wallet on RJ Chain (RJ…)
//   RJ_WALLET         this guardian's RJ wallet file (an owner of the multisig wallet)
//   RJ_CLI            path to rj-cli (default: rj-cli)
//   TRON_API          e.g. https://nile.trongrid.io
//   TRON_BRIDGE       bridge contract address (base58 T… or 41… hex)
//   TRON_CHAIN_ID     chain id the contract sees (block.chainid) – Nile: 3448148188
//   GUARDIAN_KEY      file with this guardian's ECDSA private key (hex) – keep it offline/HSM later
//   OUT               folder for attestations and the state file (default ./guardian-data)
//   DRY_RUN=1         only print what would be done
"use strict";
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const { ethers } = require("ethers");

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** TRON base58check address → 20-byte EVM address (0x…); throws on a bad checksum */
function tronToEvm(addr) {
  let n = 0n;
  for (const c of addr) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error("not base58: " + addr);
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const bytes = Buffer.from(hex, "hex");
  if (bytes.length !== 25 || bytes[0] !== 0x41) throw new Error("not a TRON address: " + addr);
  const body = bytes.subarray(0, 21);
  const check = ethers.getBytes(ethers.sha256(ethers.sha256(body))).slice(0, 4);
  if (!Buffer.from(check).equals(bytes.subarray(21))) throw new Error("bad checksum: " + addr);
  return ethers.getAddress("0x" + body.subarray(1).toString("hex"));
}

/** "TRON:<address>" → EVM address, otherwise null */
function parseMemo(memo) {
  const m = /^TRON:(T[1-9A-HJ-NP-Za-km-z]{33})$/.exec(String(memo || "").trim());
  if (!m) return null;
  try { return tronToEvm(m[1]); } catch (e) { return null; }
}

/** same as RJBridge.mintDigest */
function mintDigest(chainId, bridgeEvm, rjTxHex, to, amount) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  return ethers.keccak256(coder.encode(
    ["bytes32", "uint256", "address", "bytes32", "address", "uint256"],
    [ethers.id("RJ-BRIDGE-MINT-v1"), BigInt(chainId), bridgeEvm, ethers.keccak256("0x" + rjTxHex), to, BigInt(amount)]
  ));
}

function units8(v) { // smallest units → "12.345" for rj-cli
  const s = BigInt(v).toString().padStart(9, "0");
  const i = s.slice(0, -8), f = s.slice(-8).replace(/0+$/, "");
  return f ? i + "." + f : i;
}

async function rjRpc(url, method, params) {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(method + ": " + j.error.message);
  return j.result;
}

function loadState(file) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { return { rjHeight: 0, burns: {} }; }
}
function saveState(file, s) {
  fs.writeFileSync(file + ".tmp", JSON.stringify(s, null, 1));
  fs.renameSync(file + ".tmp", file);
}

async function rjToTron(cfg, st, wallet) {
  const info = await rjRpc(cfg.rpc, "getChainInfo", {});
  const fin = info.finalizedHeight; // only FINAL blocks – they can never be reverted
  for (let h = st.rjHeight + 1; h <= fin; h++) {
    const b = await rjRpc(cfg.rpc, "getBlockTxs", { height: h });
    if (!b.final) break;
    for (const tx of b.transactions) {
      const a = tx.action;
      if (!a || a.type !== "transfer_memo" || tx.to.toLowerCase() !== cfg.rjWallet.toLowerCase()) continue;
      const to = parseMemo(a.memo);
      if (!to) { console.log("⚠️  deposit with unusable memo (needs manual refund):", a.memo); continue; }
      const rjTx = tx;
      const d = mintDigest(cfg.chainId, cfg.bridgeEvm, rjTx.hash, to, tx.amount);
      const sig = await wallet.signMessage(ethers.getBytes(d));
      const att = { rjTx: rjTx.hash, block: h, to, amount: tx.amount, guardian: wallet.address, signature: sig };
      console.log("✍️  mint attestation", att.rjTx.slice(0, 16), "→", to, units8(tx.amount), "RJC");
      if (!cfg.dry) fs.writeFileSync(path.join(cfg.out, "attest-" + rjTx.hash.slice(0, 32) + "-" + wallet.address.slice(2, 10) + ".json"), JSON.stringify(att, null, 1));
    }
    st.rjHeight = h;
  }
}

// "RJ" + lower-case hex, or null. Mixed case must match the RJ Chain checksum (src/crypto/address.rs).
function normRj(a) {
  if (!/^RJ[0-9a-fA-F]{64}$/.test(a)) return null;
  const h = a.slice(2), low = h.toLowerCase();
  if (/[a-f]/.test(h) && /[A-F]/.test(h)) {
    const d = require("crypto").createHash("sha256").update("RJ-ADDR-v1:" + low).digest();
    for (let i = 0; i < 64; i++) {
      const c = h[i];
      if (c <= "9") continue;
      const nib = (d[i >> 1] >> (i % 2 ? 0 : 4)) & 15;
      if ((nib >= 8) !== (c <= "F")) return null;
    }
  }
  return "RJ" + low;
}

async function tronToRj(cfg, st) {
  const url = cfg.tronApi + "/v1/contracts/" + cfg.tronBridge + "/events?event_name=BurnedForRJ&only_confirmed=true&order_by=block_timestamp,asc&limit=200";
  const r = await fetch(url);
  const j = await r.json();
  const ms = await rjRpc(cfg.rpc, "getMultisig", { address: cfg.rjWallet });
  for (const ev of j.data || []) {
    const id = String(ev.result.burnId), ref = "tron:" + id;
    if (st.burns[id] === "done") continue;
    const amount = BigInt(ev.result.amount), rjAddr = normRj(String(ev.result.rjAddress));
    if (!rjAddr || amount <= 0n) { st.burns[id] = "invalid"; continue; }
    const mine = cfg.me.replace(/^RJ/, "").toLowerCase();
    const p = (ms.proposals || []).find((x) => x.reference === ref && x.state !== "cancelled");
    const cli = (args) => {
      console.log((cfg.dry ? "[dry] " : "") + "rj-cli " + args.join(" "));
      if (!cfg.dry) execFileSync(cfg.rjCli, ["--rpc", cfg.rpc, "--wallet", cfg.rjWalletFile, ...args], { stdio: "inherit" });
    };
    if (!p) {
      cli(["multisig-pay", cfg.rjWallet, rjAddr, units8(amount), "--reference", ref, "--expires", "2d"]);
    } else if (p.state === "executed") {
      st.burns[id] = "done";
    } else if (!p.approvals.map((a) => a.toLowerCase()).includes(mine)) {
      // never approve blindly: the proposal must pay exactly this burn
      const op = p.op;
      const ok = op.op === "transfer" && op.asset === "RJC" && ("RJ" + op.to.toLowerCase()) === rjAddr && BigInt(op.amount) === amount;
      if (!ok) { console.log("🚨 proposal", p.id.slice(0, 16), "does NOT match burn", id, "– not approving"); continue; }
      cli(["multisig-approve", p.id]);
    }
  }
}

async function main() {
  const env = process.env;
  const need = (k) => { if (!env[k]) { console.error("missing " + k); process.exit(2); } return env[k]; };
  const cfg = {
    rpc: need("RJ_RPC"), rjWallet: need("RJ_BRIDGE_WALLET"), rjWalletFile: need("RJ_WALLET"), rjCli: env.RJ_CLI || "rj-cli",
    tronApi: need("TRON_API"), tronBridge: need("TRON_BRIDGE"), chainId: need("TRON_CHAIN_ID"),
    out: env.OUT || "./guardian-data", dry: env.DRY_RUN === "1",
  };
  cfg.bridgeEvm = cfg.tronBridge.startsWith("T") ? tronToEvm(cfg.tronBridge) : ethers.getAddress("0x" + cfg.tronBridge.replace(/^(0x|41)/, ""));
  cfg.me = JSON.parse(fs.readFileSync(cfg.rjWalletFile, "utf8")).address || "";
  const wallet = new ethers.Wallet(fs.readFileSync(need("GUARDIAN_KEY"), "utf8").trim());
  fs.mkdirSync(cfg.out, { recursive: true });
  const stFile = path.join(cfg.out, "state.json");
  const st = loadState(stFile);
  console.log("🛡  guardian", wallet.address, "watching", cfg.rjWallet, "⇄", cfg.tronBridge, cfg.dry ? "(dry run)" : "");
  for (;;) {
    try { await rjToTron(cfg, st, wallet); } catch (e) { console.error("RJ side:", e.message); }
    try { await tronToRj(cfg, st); } catch (e) { console.error("TRON side:", e.message); }
    saveState(stFile, st);
    await new Promise((r) => setTimeout(r, 10_000));
  }
}

module.exports = { tronToEvm, parseMemo, mintDigest, units8, normRj };
if (require.main === module) main();
