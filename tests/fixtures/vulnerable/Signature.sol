// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract AirdropClaim {
    address public signer;
    mapping(address => uint256) public claimed;

    constructor(address s) {
        signer = s;
    }

    function claim(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked(msg.sender, amount));
        address who = ecrecover(digest, v, r, s);
        require(who == signer, "bad signature");
        claimed[msg.sender] = amount;
    }
}
