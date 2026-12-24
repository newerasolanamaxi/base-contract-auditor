// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Payouts {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function payout(address payable to, uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        (bool ok, ) = to.call{value: amount}("");
    }
}
