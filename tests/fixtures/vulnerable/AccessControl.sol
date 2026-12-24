// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract FeePool {
    address public owner;
    uint256 public feeBps;
    mapping(address => uint256) public credit;

    constructor() {
        owner = msg.sender;
    }

    function setFee(uint256 newFee) external {
        feeBps = newFee;
    }

    function mintTo(address to, uint256 amount) external {
        credit[to] += amount;
    }
}
