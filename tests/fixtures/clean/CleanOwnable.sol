// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Registry {
    address public owner;
    mapping(address => bool) public allowed;

    event OwnerChanged(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setAllowed(address account, bool status) external onlyOwner {
        require(account != address(0), "zero address");
        allowed[account] = status;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero address");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
