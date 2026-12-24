// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract TipJar {
    mapping(address => uint256) public tips;

    receive() external payable {
        tips[msg.sender] += msg.value;
    }

    function tip() external payable {
        tips[msg.sender] += msg.value;
    }
}
