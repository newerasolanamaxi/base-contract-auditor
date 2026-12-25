// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

interface IERC20View {
    function balanceOf(address who) external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Read shapes taken from live Base contracts on 2026-12-25: a balance read followed by a
/// state write is not reentrancy, because a view call is a STATICCALL. A token transfer
/// followed by a state write still is, so BA-001 must keep firing there.
contract ViewCalls {
    mapping(address => uint256) public credit;

    function readThenWrite(address token, address who) external {
        uint256 held = IERC20View(token).balanceOf(who);
        uint256 supply = IERC20View(token).totalSupply();
        credit[who] = held + supply;
    }

    function payThenWrite(address token, address who) external {
        IERC20View(token).transfer(who, 1);
        credit[who] = 0;
    }
}
