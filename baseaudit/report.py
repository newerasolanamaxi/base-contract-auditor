"""Render a Report as Markdown, JSON or SARIF."""

from __future__ import annotations

import json
from typing import Dict, List

from .model import Report, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

METHOD = """\
### How this was produced

The source is parsed with an offset-preserving Solidity reader: comments and string bodies are
blanked out before matching, so a hit is real code and every location maps to the original
file:line. Each detector encodes one bug class with a structural check (call order, caller
checks, cast widths, swap arguments), not a keyword list. Detectors are listed in the appendix.

### Limits you should know

- This is static analysis of verified source. It does not execute the contract, fuzz it, or prove
  properties. Absence of findings is not a clean bill of health.
- Unverified or bytecode-only contracts cannot be analysed; the tool stops rather than guessing.
- Cross-contract and economic invariants (oracle design, collateral maths, governance) are only
  flagged when the pattern is visible in the source of the audited contract.
- Base-specific behaviour (2-second L2 blocks, sequencer ordering, USDC's 6 decimals and
  proxy shape) is checked where it changes a finding's meaning, not exhaustively.
- Confidence is stated per finding: High means the pattern is unambiguous in the source, Medium
  means a reviewer should confirm the surrounding logic.
"""


def render_markdown(report: Report) -> str:
    counts = report.counts()
    target = report.target
    lines: List[str] = []
    add = lines.append

    add("# Smart contract security report: %s" % (target.label or target.address or "local sources"))
    add("")
    add("| Field | Value |")
    add("| --- | --- |")
    if target.address:
        add("| Address | `%s` |" % target.address)
    add("| Chain | %s (chain id %d) |" % (target.chain_name, target.chain_id))
    if target.verified is not None:
        add("| Source | %s |" % ("verified" + (" via " + target.verification_source if target.verification_source else "") if target.verified else "unverified"))
    if target.compiler:
        add("| Compiler | %s |" % target.compiler)
    if target.proxy and target.proxy.get("isProxy"):
        _impls = target.proxy.get("implementations") or []
        _names = []
        for _item in _impls:
            if isinstance(_item, dict):
                _names.append(str(_item.get("address") or _item.get("name") or ""))
            else:
                _names.append(str(_item))
        add("| Proxy | yes, implementation `%s` |" % (", ".join(n for n in _names if n) or "unknown"))
    add("| Files analysed | %d |" % len(report.files))
    add("| Detectors run | %d |" % report.detectors_run)
    add("| Generated | %s |" % report.generated_at)
    add("| Tool | base-contract-auditor %s |" % report.tool_version)
    add("")

    add("## Result")
    add("")
    add("**%s**" % _verdict(report))
    add("")
    add("Risk score **%d/100** (weighted: Critical 40, High 15, Medium 5, Low 1)." % report.risk_score())
    add("")
    add("| Severity | Count |")
    add("| --- | --- |")
    for severity in SEVERITY_ORDER:
        add("| %s | %d |" % (severity.label, counts[severity.label]))
    add("| **Total** | **%d** |" % len(report.findings))
    add("")

    if report.findings:
        add("## Findings")
        add("")
        for index, finding in enumerate(report.findings, start=1):
            add("### %d. [%s] %s (%s)" % (index, finding.severity.label.upper(), finding.title, finding.detector))
            add("")
            add("`%s:%d` · %s%s · confidence %s" % (
                finding.path,
                finding.line,
                finding.contract,
                ("." + finding.function) if finding.function else "",
                finding.confidence.label,
            ))
            add("")
            if finding.snippet:
                add("```solidity")
                add(finding.snippet)
                add("```")
                add("")
            add("**What it is.** %s" % finding.description)
            add("")
            add("**Why it matters.** %s" % finding.impact)
            add("")
            add("**Fix.** %s" % finding.recommendation)
            add("")
            if finding.references:
                add("References: %s" % ", ".join(finding.references))
                add("")
    else:
        add("## Findings")
        add("")
        add("None of the %d detectors fired on this source." % report.detectors_run)
        add("")

    add("## Method")
    add("")
    add(METHOD)
    if report.notes:
        add("### Run notes")
        add("")
        for note in report.notes:
            add("- %s" % note)
        add("")

    add("## Appendix: detector set")
    add("")
    add("| ID | Check | Severity |")
    add("| --- | --- | --- |")
    from .detectors import REGISTRY

    for det in sorted(REGISTRY, key=lambda d: d.id):
        add("| %s | %s | %s |" % (det.id, det.title, det.severity.label))
    add("")
    return "\n".join(lines) + "\n"


def _verdict(report: Report) -> str:
    from .engine import verdict

    return verdict(report)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"


SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: Report) -> str:
    from .detectors import REGISTRY

    rules = [
        {
            "id": det.id,
            "name": det.title.replace(" ", ""),
            "shortDescription": {"text": det.title},
            "fullDescription": {"text": det.description},
            "help": {"text": "%s\n\nFix: %s" % (det.impact, det.recommendation)},
            "defaultConfiguration": {"level": SARIF_LEVEL[det.severity]},
            "properties": {"severity": det.severity.label, "tags": ["security", "solidity"]},
        }
        for det in sorted(REGISTRY, key=lambda d: d.id)
    ]
    results = []
    for finding in report.findings:
        results.append(
            {
                "ruleId": finding.detector,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": "%s: %s" % (finding.title, finding.description)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": max(1, finding.line)},
                        },
                        "logicalLocations": [{"fullyQualifiedName": "%s.%s" % (finding.contract, finding.function)}],
                    }
                ],
                "properties": {"severity": finding.severity.label, "confidence": finding.confidence.label},
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "base-contract-auditor",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/newerasolanamaxi/base-contract-auditor",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.generated_at,
                        "workingDirectory": {"uri": "."},
                    }
                ],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


RENDERERS = {"md": render_markdown, "json": render_json, "sarif": render_sarif}
