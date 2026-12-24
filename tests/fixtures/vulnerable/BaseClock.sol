// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract L1StyleVesting {
    uint256 public startBlock;
    mapping(address => uint256) public released;

    function setStart(uint256 blockNumber) external {
        startBlock = blockNumber;
    }

    function claim() external {
        require(block.number >= startBlock + 43200, "still locked");
        released[msg.sender] = 1;
    }
}
