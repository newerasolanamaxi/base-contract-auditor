"""Guard shapes read by hand from live Base contracts (2026-12-25).

Two things are tested here. A guarded function must not be reported as callable by
anyone, as an open initializer, or as an arbitrary call. A genuinely open one must
still be reported, so the fix cannot buy precision by going blind.
"""

import os
import unittest

from baseaudit.detectors import AUTH_HELPER_RE, has_caller_guard
from baseaudit.engine import SourceFile, parse_sources, run_detectors

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")


def findings_for(relpath):
    path = os.path.join(FIXTURES, relpath)
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    parsed = parse_sources([SourceFile(path=relpath, content=text)])
    return {f.detector for f in run_detectors(parsed)}


class GuardShapes(unittest.TestCase):
    def test_guarded_functions_are_not_flagged(self):
        found = findings_for(os.path.join("clean", "GuardedShapes.sol"))
        for detector in ("BA-002", "BA-007", "BA-015"):
            self.assertNotIn(detector, found, "guarded function still flagged: %s" % detector)

    def test_open_functions_are_still_flagged(self):
        for relpath, detector in (
            ("vulnerable/AccessControl.sol", "BA-002"),
            ("vulnerable/Initializer.sol", "BA-007"),
            ("vulnerable/ArbitraryCall.sol", "BA-015"),
        ):
            self.assertIn(detector, findings_for(os.path.join(relpath)), "%s went blind on %s" % (detector, relpath))

    def test_guard_shapes(self):
        guarded = [
            'require(msg.sender == deployer && factory == address(0), "init");',
            "if (msg.sender != factory) revert NotFactory();",
            "if (pools.length == 0 || msg.sender != owner) revert NotFactory();",
            "if (msg.sender != deployer || factory != address(0)) revert AlreadySet();",
            "if (_msgSender() != owner) { revert NotOwner(); }",
            "_checkOwner();",
        ]
        for body in guarded:
            self.assertTrue(has_caller_guard(body), "missed guard: %s" % body)

    def test_non_guards(self):
        unguarded = [
            "emit Ref(msg.sender == referrer);",
            "if (msg.sender == referrer) { bonus[msg.sender] += 1; }",
            "require(msg.sender != address(0));",
            "amount = claimable[id][msg.sender];",
            "owner = msg.sender;",
            "factory = factory_;",
        ]
        for body in unguarded:
            self.assertFalse(has_caller_guard(body), "false guard: %s" % body)

    def test_view_calls_are_not_reentrancy(self):
        path = os.path.join(FIXTURES, "mixed", "ViewCalls.sol")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        parsed = parse_sources([SourceFile(path="mixed/ViewCalls.sol", content=text)])
        findings = run_detectors(parsed)
        flagged = {f.function for f in findings if f.detector == "BA-001"}
        self.assertNotIn("readThenWrite", flagged, "a balance read is not an external call")
        self.assertIn("payThenWrite", flagged, "a token transfer before a write is still reentrancy")

    def test_slippage_bounds_are_recognised(self):
        path = os.path.join(FIXTURES, "mixed", "RouterSlippage.sol")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        parsed = parse_sources([SourceFile(path="mixed/RouterSlippage.sol", content=text)])
        flagged = {f.function for f in run_detectors(parsed) if f.detector == "BA-012"}
        for bounded in ("buyExactOut", "sellExactOut", "sellVia"):
            self.assertNotIn(bounded, flagged, "bounded swap flagged: %s" % bounded)
        self.assertIn("swapNoBound", flagged, "an unbounded swap must still be flagged")

    def test_declared_view_methods_are_static(self):
        path = os.path.join(FIXTURES, "mixed", "DeclaredViews.sol")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        parsed = parse_sources([SourceFile(path="mixed/DeclaredViews.sol", content=text)])
        flagged = {f.function for f in run_detectors(parsed) if f.detector == "BA-001"}
        self.assertNotIn("checkThenWrite", flagged, "a declared view method is a STATICCALL")
        self.assertIn("registerThenWrite", flagged, "a state-changing interface call is still reentrancy")


if __name__ == "__main__":
    unittest.main()
