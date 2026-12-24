// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Packed {
    uint256 public total;

    function setTotal(uint256 amount) external {
        total = amount;
    }

    function pack(uint256 amount) external pure returns (uint128) {
        return uint128(amount);
    }
}
