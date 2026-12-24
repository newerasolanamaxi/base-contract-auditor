// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Forwarder {
    address public implementation;

    function forward(address impl, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory out) = impl.delegatecall(data);
        require(ok, "delegatecall failed");
        return out;
    }
}
