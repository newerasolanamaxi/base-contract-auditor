// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract Initializable {
    bool private _initialized;
    modifier initializer() {
        require(!_initialized, "initialized");
        _;
        _initialized = true;
    }
}

abstract contract UUPSUpgradeable {
    function _authorizeUpgrade(address newImplementation) internal virtual;
}

contract VaultV1 is Initializable, UUPSUpgradeable {
    address public owner;
    uint256 public totalAssets;

    function initialize(address o) external initializer {
        owner = o;
    }

    function _authorizeUpgrade(address) internal override {
        require(msg.sender == owner, "not owner");
    }
}
