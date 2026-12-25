// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// Guard shapes read by hand from live Base contracts on 2026-12-25.
/// Every privileged function here is protected, so BA-002, BA-007 and BA-015
/// must stay quiet. The point is the shape of the guard, not the code.
contract GuardedShapes {
    address public immutable deployer;
    address public factory;
    address public keeper;
    address public owner;
    bool public paused;
    mapping(address => uint256) public claimable;
    mapping(address => uint256) public bonus;

    error NotFactory();
    error NotKeeper();
    error AlreadySet();

    modifier onlyKeeper() {
        if (msg.sender != keeper) revert NotKeeper();
        _;
    }

    constructor() {
        deployer = msg.sender;
        owner = msg.sender;
    }

    // BA-007 shape: initializer guarded by an inline require on the caller.
    function init(address factory_) external {
        require(msg.sender == deployer && factory == address(0) && factory_ != address(0), "init");
        factory = factory_;
    }

    // BA-007 shape: initializer guarded by an if-revert on the caller.
    function initializeKeeper(address keeper_) external {
        if (msg.sender != deployer || keeper != address(0)) revert AlreadySet();
        keeper = keeper_;
    }

    // BA-002 shape: privileged name, guarded by an inline if-revert.
    function disablePoolOnly() external {
        if (msg.sender != factory) revert NotFactory();
        paused = true;
    }

    // BA-002 shape: privileged name, guarded by an inline if-revert on a mapping read.
    function claimCreatorFees(address[] calldata pools) external {
        if (pools.length == 0 || msg.sender != owner) revert NotFactory();
        claimable[msg.sender] += 1;
    }

    // BA-015 shape: target and calldata from the caller, but only the keeper may call it.
    function sweep(address target, bytes calldata data) external onlyKeeper {
        (bool ok, ) = target.call(data);
        require(ok, "sweep");
    }

    // A caller comparison that protects nothing: must not read as a guard.
    function noteReferrer(address referrer) external {
        if (msg.sender == referrer) {
            bonus[msg.sender] += 1;
        }
        require(msg.sender != address(0));
    }
}
