"""Report rendering and scoring."""

import json
import os
import unittest

from baseaudit.engine import SourceFile, build_report, load_paths, parse_sources, summary_line, verdict
from baseaudit.model import Severity, Target
from baseaudit.report import render_json, render_markdown, render_sarif

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")


def report_for(folder):
    files = load_paths([os.path.join(FIXTURES, folder)])
    target = Target(kind="files", label=folder, chain_name="Base")
    return build_report(parse_sources(files), target)


class ProxyLineTests(unittest.TestCase):
    def test_proxy_implementation_renders_as_addresses(self):
        files = load_paths([os.path.join(FIXTURES, "clean")])
        target = Target(kind="address", address="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                        label="usdc", chain_name="Base",
                        proxy={"isProxy": True, "proxyType": "ZeppelinOSProxy",
                               "implementations": [{"address": "0x2Ce6311ddAE708829bc0784C967b7d77D19FD779",
                                                    "name": "FiatTokenV2_2"}]})
        text = render_markdown(build_report(parse_sources(files), target))
        line = [row for row in text.splitlines() if row.startswith("| Proxy |")][0]
        self.assertIn("0x2Ce6311ddAE708829bc0784C967b7d77D19FD779", line)
        self.assertNotIn("{", line)
        self.assertNotIn("[", line)


class MarkdownTests(unittest.TestCase):
    def setUp(self):
        self.report = report_for("vulnerable")
        self.text = render_markdown(self.report)

    def test_has_the_expected_sections(self):
        for heading in ("# Smart contract security report", "## Result", "## Findings", "## Method", "## Appendix"):
            self.assertIn(heading, self.text)

    def test_every_finding_appears_with_a_location(self):
        for finding in self.report.findings:
            self.assertIn(finding.detector, self.text)
            self.assertIn("%s:%d" % (finding.path, finding.line), self.text)

    def test_summary_counts_match(self):
        counts = self.report.counts()
        self.assertIn("| **Total** | **%d** |" % len(self.report.findings), self.text)
        self.assertGreater(counts["Critical"], 0)


class JsonTests(unittest.TestCase):
    def test_json_shape(self):
        report = report_for("vulnerable")
        payload = json.loads(render_json(report))
        self.assertEqual(payload["tool"], "base-contract-auditor")
        self.assertIn("summary", payload)
        self.assertEqual(payload["summary"]["findings"], len(report.findings))
        self.assertIn("bySeverity", payload["summary"])
        first = payload["findings"][0]
        for key in ("detector", "title", "severity", "confidence", "location", "recommendation"):
            self.assertIn(key, first)
        self.assertIn("line", first["location"])

    def test_findings_are_sorted_by_severity(self):
        report = report_for("vulnerable")
        severities = [int(f.severity) for f in report.findings]
        self.assertEqual(severities, sorted(severities, reverse=True))


class SarifTests(unittest.TestCase):
    def test_sarif_is_valid_json_with_results(self):
        report = report_for("vulnerable")
        payload = json.loads(render_sarif(report))
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertTrue(run["tool"]["driver"]["rules"])
        self.assertEqual(len(run["results"]), len(report.findings))
        for result in run["results"]:
            self.assertIn(result["level"], ("error", "warning", "note"))
            self.assertTrue(result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1)


class ScoringTests(unittest.TestCase):
    def test_clean_report_scores_zero_and_passes(self):
        report = report_for("clean")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.risk_score(), 0)
        self.assertFalse(report.gate(Severity.LOW))
        self.assertIn("No issues found", verdict(report))

    def test_critical_dominates_the_score(self):
        report = report_for("vulnerable")
        self.assertEqual(report.max_severity(), Severity.CRITICAL)
        self.assertEqual(report.risk_score(), 100)
        self.assertTrue(report.gate(Severity.CRITICAL))
        self.assertIn("Do not deploy", verdict(report))

    def test_summary_line_lists_only_present_severities(self):
        report = report_for("clean")
        self.assertEqual(summary_line(report), "no findings")

    def test_gate_thresholds(self):
        report = report_for("vulnerable")
        self.assertTrue(report.gate(Severity.HIGH))
        self.assertTrue(report.gate(Severity.LOW))


class EmptySourceTests(unittest.TestCase):
    def test_file_without_contracts_does_not_crash(self):
        source = SourceFile("empty.sol", "// nothing here\n")
        report = build_report(parse_sources([source]), Target(kind="files", label="empty"))
        self.assertTrue(all(int(f.severity) <= 1 for f in report.findings))
        self.assertIn("## Method", render_markdown(report))


if __name__ == "__main__":
    unittest.main()
