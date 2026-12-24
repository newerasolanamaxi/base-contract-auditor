// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Lottery {
    uint256 public round;
    mapping(uint256 => address) public winner;

    function draw() external returns (address) {
        uint256 ticket = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender, round))) % 1000;
        round += 1;
        winner[round] = msg.sender;
        return msg.sender;
    }
}
