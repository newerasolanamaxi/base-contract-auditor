// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract BatchExecutor {
    function execute(address target, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory out) = target.call{value: msg.value}(data);
        require(ok, "call failed");
        return out;
    }
}
