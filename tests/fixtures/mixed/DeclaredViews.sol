// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// Read by hand from a live Base contract on 2026-12-25: the call the detector flagged was a
/// view method declared in the same file. The declaration, not the name, decides STATICCALL.
interface IPluginList {
    function isListedPlugin(address plugin) external view returns (bool);
    function register(address plugin) external;
}

contract DeclaredViews {
    mapping(address => bool) public seen;

    function checkThenWrite(address list, address plugin) external {
        bool listed = IPluginList(list).isListedPlugin(plugin);
        seen[plugin] = listed;
    }

    function registerThenWrite(address list, address plugin) external {
        IPluginList(list).register(plugin);
        seen[plugin] = true;
    }
}
