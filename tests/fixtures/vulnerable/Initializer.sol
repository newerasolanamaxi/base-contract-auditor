// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract UpgradeableBox {
    address public owner;
    uint256 public value;

    function initialize(address newOwner, uint256 startValue) public {
        owner = newOwner;
        value = startValue;
    }
}
