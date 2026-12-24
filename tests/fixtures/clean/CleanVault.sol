// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

library SafeERC20 {
    function safeTransfer(IERC20 token, address to, uint256 amount) internal {
        require(token.transfer(to, amount), "safeTransfer failed");
    }

    function safeTransferFrom(IERC20 token, address from, address to, uint256 amount) internal {
        require(token.transferFrom(from, to, amount), "safeTransferFrom failed");
    }
}

contract CleanVault {
    using SafeERC20 for IERC20;

    IERC20 public immutable asset;
    address public owner;
    address public guardian;
    uint256 public totalAssets;
    bool private _entered;

    mapping(address => uint256) public shares;

    event Deposited(address indexed account, uint256 amount, uint256 minted);
    event Withdrawn(address indexed account, uint256 amount, uint256 burned);

    error NotOwner();
    error ZeroAddress();
    error Reentrancy();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_entered) revert Reentrancy();
        _entered = true;
        _;
        _entered = false;
    }

    constructor(IERC20 asset_) {
        asset = asset_;
        owner = msg.sender;
    }

    function setGuardian(address newGuardian) external onlyOwner {
        if (newGuardian == address(0)) revert ZeroAddress();
        guardian = newGuardian;
    }

    function deposit(uint256 amount) external nonReentrant returns (uint256 minted) {
        require(amount > 0, "zero amount");
        minted = totalAssets == 0 ? amount : amount * totalAssets / totalAssets;
        shares[msg.sender] += minted;
        totalAssets += amount;
        asset.safeTransferFrom(msg.sender, address(this), amount);
        emit Deposited(msg.sender, amount, minted);
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(shares[msg.sender] >= amount, "insufficient shares");
        shares[msg.sender] -= amount;
        totalAssets -= amount;
        asset.safeTransfer(msg.sender, amount);
        emit Withdrawn(msg.sender, amount, amount);
    }
}
