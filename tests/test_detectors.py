"""Precision tests: every planted bug is caught, clean code stays quiet."""

import os
import unittest

from baseaudit.engine import SourceFile, parse_sources, run_detectors

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")

# file -> detectors that must fire
EXPECTED = {
    "Reentrancy.sol": {"BA-001"},
    "AccessControl.sol": {"BA-002"},
    "UncheckedCall.sol": {"BA-003"},
    "TxOrigin.sol": {"BA-004"},
    "Delegatecall.sol": {"BA-005"},
    "Selfdestruct.sol": {"BA-006"},
    "Initializer.sol": {"BA-007"},
    "Randomness.sol": {"BA-008"},
    "Oracle.sol": {"BA-009"},
    "Erc20Unchecked.sol": {"BA-010"},
    "Signature.sol": {"BA-011"},
    "Slippage.sol": {"BA-012"},
    "Loop.sol": {"BA-013"},
    "Secret.sol": {"BA-014"},
    "ArbitraryCall.sol": {"BA-015"},
    "Downcast.sol": {"BA-016"},
    "BaseClock.sol": {"BA-017"},
    "Payable.sol": {"BA-018"},
    "ZeroAddress.sol": {"BA-019"},
    "Approve.sol": {"BA-024"},
    "FeeOnTransfer.sol": {"BA-026"},
    "SharePrice.sol": {"BA-027"},
    "Upgradeable.sol": {"BA-022"},
}

# detectors that must NOT fire on a given vulnerable fixture, to catch over-reach
MUST_NOT = {
    "Reentrancy.sol": {"BA-005", "BA-006", "BA-014", "BA-015"},
    "AccessControl.sol": {"BA-001", "BA-003"},
    "UncheckedCall.sol": {"BA-001", "BA-018"},
    "TxOrigin.sol": {"BA-001", "BA-023"},
    "Oracle.sol": {"BA-008", "BA-016"},
    "Slippage.sol": {"BA-009", "BA-010"},
    "Downcast.sol": {"BA-002"},
    "BaseClock.sol": {"BA-008"},
    "Approve.sol": {"BA-001", "BA-023"},
}

CLEAN = [
    "CleanVault.sol",
    "CleanOwnable.sol",
    "CleanOracle.sol",
    "CleanSwap.sol",
    "CleanRandom.sol",
    "CleanToken.sol",
]


def analyse(path):
    with open(path, encoding="utf-8") as handle:
        source = SourceFile(os.path.basename(path), handle.read())
    return run_detectors(parse_sources([source]))


class VulnerableFixtures(unittest.TestCase):
    def test_every_planted_bug_is_found(self):
        for name, expected in sorted(EXPECTED.items()):
            with self.subTest(fixture=name):
                path = os.path.join(FIXTURES, "vulnerable", name)
                found = {f.detector for f in analyse(path)}
                missing = expected - found
                self.assertFalse(missing, "%s did not trigger %s (got %s)" % (name, sorted(missing), sorted(found)))

    def test_no_over_reach(self):
        for name, forbidden in sorted(MUST_NOT.items()):
            with self.subTest(fixture=name):
                path = os.path.join(FIXTURES, "vulnerable", name)
                found = {f.detector for f in analyse(path)}
                self.assertFalse(forbidden & found, "%s wrongly triggered %s" % (name, sorted(forbidden & found)))

    def test_findings_are_located(self):
        for name in EXPECTED:
            path = os.path.join(FIXTURES, "vulnerable", name)
            for finding in analyse(path):
                self.assertGreaterEqual(finding.line, 1)
                self.assertTrue(finding.snippet)
                self.assertTrue(finding.contract)
                self.assertTrue(finding.recommendation)


class CleanFixtures(unittest.TestCase):
    def test_clean_contracts_produce_no_findings(self):
        for name in CLEAN:
            with self.subTest(fixture=name):
                path = os.path.join(FIXTURES, "clean", name)
                findings = analyse(path)
                self.assertEqual([], [(f.detector, f.line) for f in findings])

    def test_no_high_or_critical_anywhere_in_clean_set(self):
        for name in CLEAN:
            path = os.path.join(FIXTURES, "clean", name)
            for finding in analyse(path):
                self.assertLess(int(finding.severity), 3, "%s: %s" % (name, finding.title))


class DetectorRegistryTests(unittest.TestCase):
    def test_ids_are_unique_and_ordered(self):
        from baseaudit.detectors import REGISTRY

        ids = [det.id for det in REGISTRY]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids, sorted(ids))

    def test_every_detector_is_documented(self):
        from baseaudit.detectors import REGISTRY

        for det in REGISTRY:
            self.assertTrue(det.title)
            self.assertTrue(det.description)
            self.assertTrue(det.impact)
            self.assertTrue(det.recommendation)

    def test_only_filter_limits_the_run(self):
        path = os.path.join(FIXTURES, "vulnerable", "Reentrancy.sol")
        with open(path, encoding="utf-8") as handle:
            source = SourceFile("Reentrancy.sol", handle.read())
        findings = run_detectors(parse_sources([source]), only={"BA-004"})
        self.assertEqual([], findings)


if __name__ == "__main__":
    unittest.main()
