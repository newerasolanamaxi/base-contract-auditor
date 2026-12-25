// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// Shapes read by hand from one live Base router on 2026-12-25. The exact-output and
/// minEthOut forms are bounded and must stay quiet; a plain swap with no bound must fire.
contract RouterSlippage {
    error Slippage();

    function _swap(address coin, bool buy, int256 amount) internal returns (uint256, uint256) {
        return (uint256(amount), uint256(amount));
    }

    function buyExactOut(address coin, uint256 coinOut, address to) external payable returns (uint256 paid) {
        (paid, ) = _swap(coin, true, int256(coinOut));
        if (paid > msg.value) revert Slippage();
        if (msg.value - paid > 0) {
            payable(to).transfer(msg.value - paid);
        }
    }

    function sellExactOut(address coin, uint256 ethOut, uint256 maxIn, address to) external returns (uint256 coinIn) {
        (, coinIn) = _swap(coin, false, int256(ethOut));
        if (coinIn > maxIn) revert Slippage();
    }

    function sellVia(address coin, uint256 amountIn, uint256 minEthOut, address to) external returns (uint256 out) {
        (out, ) = _swap(coin, false, int256(amountIn));
        if (out < minEthOut) revert Slippage();
    }

    function swapNoBound(address coin, uint256 amountIn, address to) external returns (uint256 out) {
        (out, ) = _swap(coin, false, int256(amountIn));
    }
}
