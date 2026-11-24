require("@nomicfoundation/hardhat-ethers");
// TRON's TVM is EVM-compatible: the same Solidity is compiled with TronBox / tron-solc for the
// deployment on Nile; the logic is tested here on Hardhat's EVM.
module.exports = { solidity: { version: "0.8.24", settings: { optimizer: { enabled: true, runs: 200 } } } };
