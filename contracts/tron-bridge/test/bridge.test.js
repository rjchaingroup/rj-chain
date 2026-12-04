// npm install && npx hardhat test
const { expect } = require("chai");
const { ethers } = require("hardhat");

const RJ = "RJ" + "ab".repeat(32);
const RJTX = "0x" + "11".repeat(64); // a 64-byte RJ Chain tx hash

// small helpers instead of extra plugins: expect a revert with a given custom error
async function reverts(p, name) {
  try { await p; } catch (e) {
    const m = String(e.message || e);
    if (name && !m.includes(name)) throw new Error("expected " + name + ", got: " + m);
    return;
  }
  throw new Error("expected revert" + (name ? " " + name : ""));
}

async function sign(signers, digest) {
  // sorted by address, strictly ascending (the contract rejects duplicates and unsorted lists)
  const s = [...signers].sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
  return Promise.all(s.map((w) => w.signMessage(ethers.getBytes(digest))));
}

describe("RJBridge", function () {
  let bridge, token, g, user, other;

  beforeEach(async () => {
    const all = await ethers.getSigners();
    g = all.slice(0, 3);
    [user, other] = all.slice(3, 5);
    const F = await ethers.getContractFactory("RJBridge");
    bridge = await F.deploy(g.map((x) => x.address), 2, 1_000_000n * 10n ** 8n);
    token = await ethers.getContractAt("WRJC", await bridge.token());
  });

  it("mints with 2 of 3 guardian signatures, once per RJ transaction", async () => {
    const d = await bridge.mintDigest(RJTX, user.address, 500n);
    await bridge.connect(other).mint(RJTX, user.address, 500n, await sign([g[0], g[2]], d));
    expect(await token.balanceOf(user.address)).to.equal(500n);
    await reverts(bridge.mint(RJTX, user.address, 500n, await sign([g[0], g[1]], d)), "AlreadyProcessed");
  });

  it("rejects too few, duplicate, unsorted, foreign and tampered signatures", async () => {
    const d = await bridge.mintDigest(RJTX, user.address, 500n);
    const one = await sign([g[0]], d);
    await reverts(bridge.mint(RJTX, user.address, 500n, one), "BadSignatures");
    await reverts(bridge.mint(RJTX, user.address, 500n, [one[0], one[0]]), "BadSignatures");
    const two = await sign([g[0], g[1]], d);
    await reverts(bridge.mint(RJTX, user.address, 500n, [two[1], two[0]]), "BadSignatures");
    const foreign = await sign([g[0], other], d);
    await reverts(bridge.mint(RJTX, user.address, 500n, foreign), "BadSignatures");
    // valid signatures for 500 do not mint 5000 or pay someone else
    await reverts(bridge.mint(RJTX, user.address, 5000n, two), "BadSignatures");
    await reverts(bridge.mint(RJTX, other.address, 500n, two), "BadSignatures");
  });

  it("rejects high-s (malleable) signatures", async () => {
    const d = await bridge.mintDigest(RJTX, user.address, 7n);
    const sigs = await sign([g[0], g[1]], d);
    const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const malleate = (sig) => {
      const b = ethers.getBytes(sig);
      const s = BigInt(ethers.hexlify(b.slice(32, 64)));
      const s2 = ethers.toBeHex(N - s, 32);
      const v = b[64] === 27 ? 28 : 27;
      return ethers.concat([b.slice(0, 32), s2, new Uint8Array([v])]);
    };
    await reverts(bridge.mint(RJTX, user.address, 7n, [malleate(sigs[0]), sigs[1]]), "BadSignatures");
  });

  it("enforces the 24 h mint limit", async () => {
    const big = 1_000_000n * 10n ** 8n;
    const tx1 = "0x" + "21".repeat(64), tx2 = "0x" + "22".repeat(64);
    await bridge.mint(tx1, user.address, big, await sign([g[0], g[1]], await bridge.mintDigest(tx1, user.address, big)));
    await reverts(bridge.mint(tx2, user.address, 1n, await sign([g[0], g[1]], await bridge.mintDigest(tx2, user.address, 1n))), "LimitExceeded");
    await ethers.provider.send("evm_increaseTime", [86400]);
    await bridge.mint(tx2, user.address, 1n, await sign([g[0], g[1]], await bridge.mintDigest(tx2, user.address, 1n)));
  });

  it("burns for an RJ address and checks the address format", async () => {
    const d = await bridge.mintDigest(RJTX, user.address, 900n);
    await bridge.mint(RJTX, user.address, 900n, await sign([g[0], g[1]], d));
    await token.connect(user).approve(await bridge.getAddress(), 900n);
    await reverts(bridge.connect(user).burn(100n, "RJxyz"), "BadRjAddress");
    // checksum (same vector as src/crypto/address.rs checksum_known_vector)
    const CS = "RJaBAbabAbABaBAbAbaBababAbAbaBaBAbAbABaBAbaBABABaBaBAbabaBAbabAbAB";
    await reverts(bridge.connect(user).burn(100n, "RJA" + CS.slice(3)), "BadRjAddress"); // one letter wrong case
    await reverts(bridge.connect(user).burn(100n, "RJ" + "gg".repeat(32)), "BadRjAddress");
    await (await bridge.connect(user).burn(100n, CS)).wait();
    await (await bridge.connect(user).burn(100n, "RJ" + "AB".repeat(32))).wait(); // all upper case = no checksum
    const rc = await (await bridge.connect(user).burn(200n, RJ)).wait();
    const ev = rc.logs.map((l) => { try { return bridge.interface.parseLog(l); } catch (e) { return null; } }).find((x) => x && x.name === "BurnedForRJ");
    expect(ev.args.burnId).to.equal(3n);
    expect(ev.args.from).to.equal(user.address);
    expect(ev.args.amount).to.equal(200n);
    expect(ev.args.rjAddress).to.equal(RJ);
    expect(await token.totalSupply()).to.equal(500n);
    // cannot burn someone else's tokens
    await reverts(bridge.connect(other).burn(1n, RJ));
  });

  it("any guardian pauses, unpause needs the threshold and cannot be replayed", async () => {
    await reverts(bridge.connect(user).pause(), "NotGuardian");
    await bridge.connect(g[2]).pause();
    const d = await bridge.mintDigest(RJTX, user.address, 1n);
    await reverts(bridge.mint(RJTX, user.address, 1n, await sign([g[0], g[1]], d)), "IsPaused");
    const ud = await bridge.adminDigest(ethers.encodeBytes32String("unpause"), "0x", 0n);
    const usigs = await sign([g[0], g[1]], ud);
    await bridge.unpause(usigs);
    expect(await bridge.paused()).to.equal(false);
    await bridge.connect(g[0]).pause();
    await reverts(bridge.unpause(usigs), "BadSignatures"); // nonce moved on
  });

  it("guardian set changes need the threshold and a majority threshold", async () => {
    const all = await ethers.getSigners();
    const ng = [all[5].address, all[6].address, all[7].address, all[8].address];
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const bad = await bridge.adminDigest(ethers.encodeBytes32String("setGuardians"), coder.encode(["address[]", "uint8"], [ng, 2]), 0n);
    await reverts(bridge.setGuardians(ng, 2, await sign([g[0], g[1]], bad)), "BadGuardians"); // 2 of 4 is no majority
    const ok = await bridge.adminDigest(ethers.encodeBytes32String("setGuardians"), coder.encode(["address[]", "uint8"], [ng, 3]), 0n);
    await bridge.setGuardians(ng, 3, await sign([g[0], g[1]], ok));
    expect(await bridge.isGuardian(g[0].address)).to.equal(false);
    expect(await bridge.isGuardian(ng[0])).to.equal(true);
  });

  it("wRJC: only the bridge mints/burns, transfers work", async () => {
    await reverts(token.connect(user).mint(user.address, 1n), "OnlyBridge");
    const d = await bridge.mintDigest(RJTX, user.address, 50n);
    await bridge.mint(RJTX, user.address, 50n, await sign([g[0], g[1]], d));
    await token.connect(user).transfer(other.address, 20n);
    expect(await token.balanceOf(other.address)).to.equal(20n);
    await reverts(token.connect(user).transfer(other.address, 31n), "InsufficientBalance");
    expect(await token.decimals()).to.equal(8n);
  });
});
