// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IUniswapV2Pair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract SpotPricer {
    IUniswapV2Pair public pair;

    constructor(IUniswapV2Pair p) {
        pair = p;
    }

    function priceUsdcPerWeth() external view returns (uint256) {
        (uint112 reserveWeth, uint112 reserveUsdc, ) = pair.getReserves();
        return uint256(reserveUsdc) * 1e18 / uint256(reserveWeth);
    }
}
