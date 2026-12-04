// The guardian's off-chain code must produce exactly what the contract checks
const { expect } = require("chai");
const { ethers } = require("hardhat");
const G = require("../guardian/guardian.js");

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function evmToTron(evm) {
  const body = Buffer.concat([Buffer.from([0x41]), Buffer.from(evm.slice(2), "hex")]);
  const check = Buffer.from(ethers.getBytes(ethers.sha256(ethers.sha256(body)))).subarray(0, 4);
  let n = BigInt("0x" + Buffer.concat([body, check]).toString("hex")), s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  return s;
}

describe("guardian", function () {
  it("normalises RJ addresses and refuses a wrong checksum", () => {
    const CS = "RJaBAbabAbABaBAbAbaBababAbAbaBaBAbAbABaBAbaBABABaBaBAbabaBAbabAbAB";
    expect(G.normRj(CS)).to.equal("RJ" + "ab".repeat(32));
    expect(G.normRj("RJ" + "ab".repeat(32))).to.equal("RJ" + "ab".repeat(32));
    expect(G.normRj("RJ" + "AB".repeat(32))).to.equal("RJ" + "ab".repeat(32));
    expect(G.normRj("RJA" + CS.slice(3))).to.equal(null);
    expect(G.normRj("RJ1234")).to.equal(null);
  });

  it("TRON address round trip, checksum and memo parsing", async () => {
    const [a] = await ethers.getSigners();
    const t = evmToTron(a.address);
    expect(t[0]).to.equal("T");
    expect(G.tronToEvm(t)).to.equal(a.address);
    expect(G.parseMemo("TRON:" + t)).to.equal(a.address);
    const broken = t.slice(0, -1) + (t.endsWith("a") ? "b" : "a");
    expect(G.parseMemo("TRON:" + broken)).to.equal(null);
    expect(G.parseMemo("ETH:" + t)).to.equal(null);
    expect(G.units8(123456789n)).to.equal("1.23456789");
    expect(G.units8(500000000n)).to.equal("5");
  });

  it("attestations from guardian code are accepted by the contract", async () => {
    const all = await ethers.getSigners();
    const g = all.slice(0, 3), user = all[3];
    const bridge = await (await ethers.getContractFactory("RJBridge")).deploy(g.map((x) => x.address), 2, 10n ** 18n);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const rjTx = "ab".repeat(64);
    const d = G.mintDigest(chainId, await bridge.getAddress(), rjTx, user.address, 4200n);
    expect(d).to.equal(await bridge.mintDigest("0x" + rjTx, user.address, 4200n));
    const sigs = await Promise.all([g[0], g[1]].sort((x, y) => (BigInt(x.address) < BigInt(y.address) ? -1 : 1)).map((w) => w.signMessage(ethers.getBytes(d))));
    await bridge.mint("0x" + rjTx, user.address, 4200n, sigs);
    const token = await ethers.getContractAt("WRJC", await bridge.token());
    expect(await token.balanceOf(user.address)).to.equal(4200n);
  });
});
