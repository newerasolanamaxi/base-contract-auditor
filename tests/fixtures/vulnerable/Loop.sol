// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Distributor {
    address[] public recipients;
    mapping(address => uint256) public owed;

    function add(address recipient) external {
        recipients.push(recipient);
    }

    function distribute() external {
        for (uint256 i = 0; i < recipients.length; i++) {
            owed[recipients[i]] += 1;
        }
    }
}
