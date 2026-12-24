"""CLI contract: exit codes, files written, filters."""

import json
import os
import tempfile
import unittest

from baseaudit.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")


class ScanCommand(unittest.TestCase):
    def test_scan_vulnerable_fails_the_gate_and_writes_every_format(self):
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", os.path.join(FIXTURES, "vulnerable"), "--out", out, "--format", "md,json,sarif", "--fail-on", "high"])
            self.assertEqual(code, 1)
            written = sorted(os.listdir(out))
            self.assertEqual(len(written), 3)
            self.assertTrue(any(name.endswith(".md") for name in written))
            json_path = [name for name in written if name.endswith(".json")][0]
            with open(os.path.join(out, json_path), encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertGreater(payload["summary"]["findings"], 0)

    def test_scan_clean_passes(self):
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", os.path.join(FIXTURES, "clean"), "--out", out, "--fail-on", "low"])
            self.assertEqual(code, 0)

    def test_only_filter(self):
        with tempfile.TemporaryDirectory() as out:
            code = main([
                "scan", os.path.join(FIXTURES, "vulnerable"), "--out", out, "--format", "json",
                "--only", "BA-001", "--fail-on", "high", "--label", "reentrancy-only",
            ])
            self.assertEqual(code, 1)
            json_path = [name for name in os.listdir(out) if name.endswith(".json")][0]
            with open(os.path.join(out, json_path), encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual({item["detector"] for item in payload["findings"]}, {"BA-001"})

    def test_missing_path_is_an_error(self):
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", os.path.join(out, "nope.sol"), "--out", out])
            self.assertEqual(code, 2)

    def test_detectors_command(self):
        self.assertEqual(main(["detectors"]), 0)
        self.assertEqual(main(["detectors", "--json"]), 0)


class AuditCommand(unittest.TestCase):
    def test_bad_address_is_rejected_before_any_network_call(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(main(["audit", "not-an-address", "--out", out]), 2)

    def test_unknown_address_reports_fetch_error(self):
        with tempfile.TemporaryDirectory() as out:
            code = main(["audit", "0x0000000000000000000000000000000000000000", "--out", out])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
