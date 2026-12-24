// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OriginGuard {
    address public owner;
    uint256 public pot;

    constructor() {
        owner = msg.sender;
    }

    function claimPot() external {
        require(tx.origin == owner, "not owner");
        uint256 amount = pot;
        pot = 0;
        payable(msg.sender).transfer(amount);
    }
}
