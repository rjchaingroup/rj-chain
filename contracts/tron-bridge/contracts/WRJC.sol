// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title Wrapped RJC (wRJC) – TRC-20 / ERC-20 token backed 1:1 by RJC locked on RJ Chain.
/// @notice Only the bridge contract can mint (after guardians confirmed a final RJ Chain deposit)
///         and burn (when a holder sends wRJC back to RJ Chain). 8 decimals like RJC.
contract WRJC {
    string public constant name = "Wrapped RJC";
    string public constant symbol = "wRJC";
    uint8 public constant decimals = 8;
    uint256 public totalSupply;
    address public immutable bridge;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error OnlyBridge();
    error InsufficientBalance();
    error InsufficientAllowance();
    error ZeroAddress();

    constructor(address bridge_) {
        if (bridge_ == address(0)) revert ZeroAddress();
        bridge = bridge_;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _move(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        _spend(from, msg.sender, value);
        _move(from, to, value);
        return true;
    }

    function mint(address to, uint256 value) external {
        if (msg.sender != bridge) revert OnlyBridge();
        if (to == address(0)) revert ZeroAddress();
        totalSupply += value;
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    /// @dev the bridge burns on behalf of `from`, who approved the bridge before
    function burnFrom(address from, uint256 value) external {
        if (msg.sender != bridge) revert OnlyBridge();
        _spend(from, msg.sender, value);
        uint256 b = balanceOf[from];
        if (b < value) revert InsufficientBalance();
        unchecked { balanceOf[from] = b - value; }
        totalSupply -= value;
        emit Transfer(from, address(0), value);
    }

    function _spend(address owner, address spender, uint256 value) private {
        uint256 a = allowance[owner][spender];
        if (a != type(uint256).max) {
            if (a < value) revert InsufficientAllowance();
            unchecked { allowance[owner][spender] = a - value; }
        }
    }

    function _move(address from, address to, uint256 value) private {
        if (to == address(0)) revert ZeroAddress();
        uint256 b = balanceOf[from];
        if (b < value) revert InsufficientBalance();
        unchecked { balanceOf[from] = b - value; }
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}
