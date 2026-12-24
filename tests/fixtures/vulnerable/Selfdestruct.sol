// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Killable {
    address public owner;
    uint256 public totalDeposits;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        totalDeposits += msg.value;
    }

    function destroy() external {
        selfdestruct(payable(msg.sender));
    }
}
