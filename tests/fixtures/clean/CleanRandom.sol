// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IVRFCoordinator {
    function requestRandomWords(bytes32 keyHash, uint64 subId, uint16 confirmations, uint32 callbackGas, uint32 numWords)
        external
        returns (uint256 requestId);
}

contract Raffle {
    IVRFCoordinator public immutable coordinator;
    address public immutable owner;
    mapping(uint256 => address) public entrant;
    mapping(uint256 => uint256) public fulfilledWord;
    uint256 public nextRequestId;

    event RandomnessFulfilled(uint256 indexed requestId, uint256 word);

    constructor(IVRFCoordinator coordinator_) {
        coordinator = coordinator_;
        owner = msg.sender;
    }

    function enter(bytes32 keyHash, uint64 subId) external returns (uint256 requestId) {
        requestId = coordinator.requestRandomWords(keyHash, subId, 3, 200000, 1);
        nextRequestId = requestId;
        entrant[requestId] = msg.sender;
        return requestId;
    }

    function fulfillRandomWords(uint256 requestId, uint256 word) external {
        require(msg.sender == address(coordinator), "only coordinator");
        fulfilledWord[requestId] = word;
        emit RandomnessFulfilled(requestId, word);
    }
}
