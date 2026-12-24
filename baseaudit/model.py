"""Core data model: sources, contracts, findings, reports."""

from __future__ import annotations

import dataclasses
import datetime
import enum
from typing import Dict, Iterable, List, Optional, Sequence


class Severity(enum.IntEnum):
    """Ordered so that sorting and comparisons are trivial."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[str(value).strip().upper()]
        except KeyError as exc:  # pragma: no cover - argparse guards this
            raise ValueError("unknown severity: %r" % (value,)) from exc


class Confidence(enum.IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclasses.dataclass(frozen=True)
class Finding:
    """One reported issue, anchored to a source location."""

    detector: str
    title: str
    severity: Severity
    confidence: Confidence
    path: str
    line: int
    contract: str
    function: str
    snippet: str
    description: str
    impact: str
    recommendation: str
    references: Sequence[str] = ()

    def sort_key(self):
        return (-int(self.severity), -int(self.confidence), self.path, self.line, self.detector)

    def to_dict(self) -> Dict[str, object]:
        return {
            "detector": self.detector,
            "title": self.title,
            "severity": self.severity.label,
            "confidence": self.confidence.label,
            "location": {
                "path": self.path,
                "line": self.line,
                "contract": self.contract,
                "function": self.function,
            },
            "snippet": self.snippet,
            "description": self.description,
            "impact": self.impact,
            "recommendation": self.recommendation,
            "references": list(self.references),
        }


@dataclasses.dataclass
class Target:
    """What was audited: an address on a chain, or a set of local files."""

    kind: str  # "address" or "files"
    address: Optional[str] = None
    chain_id: int = 8453
    chain_name: str = "Base"
    label: str = ""
    verified: Optional[bool] = None
    verification_source: Optional[str] = None
    compiler: Optional[str] = None
    proxy: Optional[Dict[str, object]] = None

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "kind": self.kind,
            "chainId": self.chain_id,
            "chain": self.chain_name,
            "label": self.label,
        }
        if self.address:
            data["address"] = self.address
        if self.verified is not None:
            data["verified"] = self.verified
        if self.verification_source:
            data["verificationSource"] = self.verification_source
        if self.compiler:
            data["compiler"] = self.compiler
        if self.proxy:
            data["proxy"] = self.proxy
        return data


@dataclasses.dataclass
class Report:
    target: Target
    files: List[str]
    findings: List[Finding]
    generated_at: str
    tool_version: str
    detectors_run: int
    notes: Sequence[str] = ()

    def __post_init__(self) -> None:
        self.findings = sorted(self.findings, key=lambda f: f.sort_key())

    def counts(self) -> Dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def by_severity(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def max_severity(self) -> Optional[Severity]:
        return max((f.severity for f in self.findings), default=None)

    def risk_score(self) -> int:
        """0-100. Weighted, saturating, so a single Critical dominates."""

        weights = {
            Severity.CRITICAL: 40,
            Severity.HIGH: 15,
            Severity.MEDIUM: 5,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        total = sum(weights[f.severity] for f in self.findings)
        return min(100, total)

    def gate(self, threshold: Severity) -> bool:
        """True when the report should fail a CI gate."""

        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> Dict[str, object]:
        return {
            "tool": "base-contract-auditor",
            "toolVersion": self.tool_version,
            "generatedAt": self.generated_at,
            "target": self.target.to_dict(),
            "sourceFiles": list(self.files),
            "detectorsRun": self.detectors_run,
            "summary": {
                "findings": len(self.findings),
                "bySeverity": self.counts(),
                "riskScore": self.risk_score(),
                "highestSeverity": (self.max_severity().label if self.max_severity() else None),
            },
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
        }


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def counts_line(counts: Dict[str, int]) -> str:
    order = ["Critical", "High", "Medium", "Low", "Info"]
    return " · ".join("%s %d" % (name, counts.get(name, 0)) for name in order)
