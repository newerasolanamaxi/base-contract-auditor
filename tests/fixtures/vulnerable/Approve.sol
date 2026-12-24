// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
}

contract Approver {
    IERC20 public token;

    constructor(IERC20 t) {
        token = t;
    }

    function approveRouter(address router, uint256 amount) external {
        token.approve(router, amount);
    }
}
