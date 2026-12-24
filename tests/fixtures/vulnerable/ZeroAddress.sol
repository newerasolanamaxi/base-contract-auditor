// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Treasury {
    address public owner;
    address public treasury;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setTreasury(address t) external onlyOwner {
        treasury = t;
    }
}
