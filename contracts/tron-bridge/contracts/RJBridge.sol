// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./WRJC.sol";

/// @title RJ Chain ⇄ TRON bridge (prototype for the Nile testnet)
/// @notice
///  RJ → TRON: a user sends RJC with a TransferMemo ("TRON:<address>") to the bridge's multisig
///  wallet on RJ Chain. Once that block is FINAL, every guardian checks it independently and signs
///  the mint message below. Anyone can submit `threshold` signatures → wRJC is minted, once per
///  RJ transaction.
///  TRON → RJ: a holder calls `burn` with its RJ address. Guardians wait for the TRON block to be
///  solid and pay out from the RJ multisig wallet (proposal reference "tron:<chainid>:<burnId>" –
///  RJ Chain refuses a second payout with the same reference).
/// @dev Safety rails: m-of-n guardian signatures (sorted, no duplicates, low-s), replay protection
///  per RJ transaction, a rolling 24 h mint limit, and an emergency pause that any single guardian
///  can trigger (unpausing needs the threshold).
contract RJBridge {
    WRJC public immutable token;

    address[] private guardianList;
    mapping(address => bool) public isGuardian;
    uint8 public threshold;
    /// counter for guardian-signed admin actions (replay protection)
    uint256 public adminNonce;

    mapping(bytes32 => bool) public processed;
    uint256 public dailyLimit;
    uint256 public windowStart;
    uint256 public mintedInWindow;
    bool public paused;
    uint256 public burnCount;

    bytes32 private constant MINT_TAG = keccak256("RJ-BRIDGE-MINT-v1");
    bytes32 private constant ADMIN_TAG = keccak256("RJ-BRIDGE-ADMIN-v1");
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    event Minted(bytes32 indexed rjTxKey, bytes rjTx, address indexed to, uint256 amount);
    event BurnedForRJ(uint256 indexed burnId, address indexed from, uint256 amount, string rjAddress);
    event Paused(address by);
    event Unpaused();
    event GuardiansChanged(address[] guardians, uint8 threshold);
    event DailyLimitChanged(uint256 limit);

    error IsPaused();
    error AlreadyProcessed();
    error BadSignatures();
    error LimitExceeded();
    error BadGuardians();
    error BadRjAddress();
    error NotGuardian();
    error ZeroAmount();

    constructor(address[] memory guardians_, uint8 threshold_, uint256 dailyLimit_) {
        _setGuardians(guardians_, threshold_);
        dailyLimit = dailyLimit_;
        token = new WRJC(address(this));
    }

    function guardians() external view returns (address[] memory) {
        return guardianList;
    }

    /// @notice The message guardians sign for a mint (EIP-191 personal_sign of this hash)
    function mintDigest(bytes calldata rjTx, address to, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(MINT_TAG, block.chainid, address(this), keccak256(rjTx), to, amount));
    }

    function adminDigest(bytes32 action, bytes memory data, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(ADMIN_TAG, block.chainid, address(this), action, keccak256(data), nonce));
    }

    /// @param rjTx the RJ Chain transaction hash (64 bytes) of the deposit
    function mint(bytes calldata rjTx, address to, uint256 amount, bytes[] calldata sigs) external {
        if (paused) revert IsPaused();
        if (amount == 0) revert ZeroAmount();
        bytes32 key = keccak256(rjTx);
        if (processed[key]) revert AlreadyProcessed();
        _checkSigs(mintDigest(rjTx, to, amount), sigs);
        if (block.timestamp >= windowStart + 1 days) {
            windowStart = block.timestamp;
            mintedInWindow = 0;
        }
        if (mintedInWindow + amount > dailyLimit) revert LimitExceeded();
        mintedInWindow += amount;
        processed[key] = true;
        token.mint(to, amount);
        emit Minted(key, rjTx, to, amount);
    }

    /// @notice Send wRJC back to RJ Chain. Approve this contract on the token first.
    /// @param rjAddress "RJ" + 64 lowercase hex characters
    function burn(uint256 amount, string calldata rjAddress) external returns (uint256 burnId) {
        if (paused) revert IsPaused();
        if (amount == 0) revert ZeroAmount();
        if (!_validRj(bytes(rjAddress))) revert BadRjAddress();
        token.burnFrom(msg.sender, amount);
        burnId = ++burnCount;
        emit BurnedForRJ(burnId, msg.sender, amount, rjAddress);
    }

    /// @notice Emergency stop: any single guardian
    function pause() external {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause(bytes[] calldata sigs) external {
        _checkSigs(adminDigest("unpause", "", adminNonce), sigs);
        adminNonce++;
        paused = false;
        emit Unpaused();
    }

    function setGuardians(address[] calldata g, uint8 th, bytes[] calldata sigs) external {
        _checkSigs(adminDigest("setGuardians", abi.encode(g, th), adminNonce), sigs);
        adminNonce++;
        _setGuardians(g, th);
    }

    function setDailyLimit(uint256 limit, bytes[] calldata sigs) external {
        _checkSigs(adminDigest("setDailyLimit", abi.encode(limit), adminNonce), sigs);
        adminNonce++;
        dailyLimit = limit;
        emit DailyLimitChanged(limit);
    }

    function _setGuardians(address[] memory g, uint8 th) private {
        if (g.length == 0 || g.length > 20 || th == 0 || th > g.length || th * 2 <= g.length) revert BadGuardians();
        for (uint256 i = 0; i < guardianList.length; i++) isGuardian[guardianList[i]] = false;
        for (uint256 i = 0; i < g.length; i++) {
            if (g[i] == address(0) || isGuardian[g[i]]) revert BadGuardians();
            isGuardian[g[i]] = true;
        }
        guardianList = g;
        threshold = th;
        emit GuardiansChanged(g, th);
    }

    /// signatures sorted by signer address (strictly ascending → no duplicates), each a guardian
    function _checkSigs(bytes32 digest, bytes[] calldata sigs) private view {
        if (sigs.length < threshold) revert BadSignatures();
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        address last = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            address s = _recover(h, sigs[i]);
            if (s <= last || !isGuardian[s]) revert BadSignatures();
            last = s;
        }
    }

    function _recover(bytes32 h, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) revert BadSignatures();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > HALF_N || (v != 27 && v != 28)) revert BadSignatures();
        address a = ecrecover(h, v, r, s);
        if (a == address(0)) revert BadSignatures();
        return a;
    }

    /// "RJ" + 64 hex characters. All lower or all upper case is accepted; mixed case must match the
    /// RJ Chain address checksum: hex letter i is upper case when nibble i of
    /// SHA-256("RJ-ADDR-v1:" + lower-case hex) is >= 8 (same rule as src/crypto/address.rs).
    function _validRj(bytes calldata a) private pure returns (bool) {
        if (a.length != 66 || a[0] != "R" || a[1] != "J") return false;
        bytes memory low = new bytes(64);
        bool hasUp;
        bool hasLow;
        for (uint256 i = 2; i < 66; i++) {
            bytes1 c = a[i];
            if (c >= "0" && c <= "9") {
                low[i - 2] = c;
            } else if (c >= "a" && c <= "f") {
                low[i - 2] = c;
                hasLow = true;
            } else if (c >= "A" && c <= "F") {
                low[i - 2] = bytes1(uint8(c) | 0x20);
                hasUp = true;
            } else {
                return false;
            }
        }
        if (!(hasUp && hasLow)) return true;
        bytes32 d = sha256(abi.encodePacked("RJ-ADDR-v1:", low));
        for (uint256 i = 0; i < 64; i++) {
            bytes1 c = a[i + 2];
            if (c <= "9") continue;
            uint8 nib = i % 2 == 0 ? uint8(d[i / 2]) >> 4 : uint8(d[i / 2]) & 0x0f;
            if ((nib >= 8) != (c <= "F")) return false;
        }
        return true;
    }
}
