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

contract SafeSwapper {
    IRouter public immutable router;

    constructor(IRouter r) {
        router = r;
    }

    function swap(address tokenIn, uint256 amountIn, uint256 minAmountOut, uint256 deadline) external returns (uint256) {
        require(deadline >= block.timestamp, "expired");
        address[] memory path = new address[](2);
        path[0] = tokenIn;
        path[1] = address(this);
        uint256[] memory amounts = router.swapExactTokensForTokens(amountIn, minAmountOut, path, address(this), deadline);
        require(amounts[1] >= minAmountOut, "slippage");
        return amounts[1];
    }
}
