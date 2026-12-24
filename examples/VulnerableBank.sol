// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// A small bank contract with several planted bugs, used as the worked example
/// in the README. Each defect maps to a detector in the tool.
contract ExampleBank {
    IERC20 public token;
    address public owner;
    address public oracle;
    uint256 public feeBps;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    address[] public depositors;

    constructor(IERC20 token_) {
        token = token_;
        owner = msg.sender;
    }

    function setOracle(address newOracle) external {
        oracle = newOracle;
    }

    function setFee(uint256 newFee) external {
        feeBps = newFee;
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transfer");
        balances[msg.sender] += amount;
        totalDeposits += amount;
        depositors.push(msg.sender);
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "empty");
        (bool ok, ) = msg.sender.call{value: amount}("");
        balances[msg.sender] = 0;
    }

    function pricePerShare() external view returns (uint256) {
        return token.balanceOf(address(this)) * 1e18 / (totalDeposits == 0 ? 1 : totalDeposits);
    }

    function rebate(address payable to, uint256 amount) external {
        require(tx.origin == owner, "not owner");
        to.transfer(amount);
    }

    function sweep() external {
        for (uint256 i = 0; i < depositors.length; i++) {
            balances[depositors[i]] = 0;
        }
    }

    function luckyWinner() external view returns (address) {
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.number))) % depositors.length;
        return depositors[index];
    }
}
