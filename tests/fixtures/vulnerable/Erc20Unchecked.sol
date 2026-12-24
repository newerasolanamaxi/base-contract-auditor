// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Rebate {
    IERC20 public token;
    mapping(address => uint256) public paid;

    constructor(IERC20 t) {
        token = t;
    }

    function pay(address to, uint256 amount) external {
        paid[msg.sender] += amount;
        token.transfer(to, amount);
    }
}
