// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory);
}

contract Swapper {
    IRouter public router;

    constructor(IRouter r) {
        router = r;
    }

    function swap(address tokenIn, uint256 amountIn) external {
        address[] memory path = new address[](2);
        path[0] = tokenIn;
        path[1] = address(this);
        router.swapExactTokensForTokens(amountIn, 0, path, address(this), block.timestamp);
    }
}
