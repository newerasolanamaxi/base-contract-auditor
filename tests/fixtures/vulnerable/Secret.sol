// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Relayer {
    string private deployerPrivateKey = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    address public relayer;

    function setRelayer(address r) external {
        relayer = r;
    }
}
