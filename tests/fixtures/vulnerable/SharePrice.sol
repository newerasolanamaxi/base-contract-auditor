// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract YieldVault {
    IERC20 public asset;
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    constructor(IERC20 a) {
        asset = a;
    }

    function deposit(uint256 amount) external returns (uint256 minted) {
        minted = totalShares == 0 ? amount : amount * totalShares / asset.balanceOf(address(this));
        shares[msg.sender] += minted;
        totalShares += minted;
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer failed");
    }
}
