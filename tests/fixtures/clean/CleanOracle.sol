// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface AggregatorV3Interface {
    function decimals() external view returns (uint8);
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

contract PriceConsumer {
    AggregatorV3Interface public immutable feed;
    uint256 public immutable maxStaleness;

    constructor(AggregatorV3Interface feed_, uint256 maxStaleness_) {
        feed = feed_;
        maxStaleness = maxStaleness_;
    }

    function price() external view returns (int256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        require(answer > 0, "bad answer");
        require(updatedAt != 0 && block.timestamp - updatedAt <= maxStaleness, "stale price");
        return answer;
    }
}
