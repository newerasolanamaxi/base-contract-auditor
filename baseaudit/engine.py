"""Run the detector set over a set of Solidity sources."""

from __future__ import annotations

import dataclasses
import os
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import detectors as detector_module
from .model import Confidence, Finding, Report, Severity, Target, now_utc
from .solidity import SolFile, parse


@dataclasses.dataclass
class SourceFile:
    path: str  # display path used in the report
    content: str


def load_paths(paths: Sequence[str]) -> List[SourceFile]:
    """Read .sol files from files and directories (recursively)."""

    collected: List[SourceFile] = []
    for path in paths:
        if os.path.isdir(path):
            for root, _dirs, names in os.walk(path):
                for name in sorted(names):
                    if name.endswith(".sol"):
                        full = os.path.join(root, name)
                        collected.append(SourceFile(os.path.relpath(full, path), _read(full)))
        elif os.path.isfile(path):
            collected.append(SourceFile(os.path.basename(path), _read(path)))
        else:
            raise FileNotFoundError(path)
    if not collected:
        raise FileNotFoundError("no .sol files found in %s" % (", ".join(paths),))
    return collected


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def parse_sources(files: Sequence[SourceFile]) -> List[SolFile]:
    return [parse(item.path, item.content) for item in files]


def run_detectors(files: Sequence[SolFile], only: Optional[Set[str]] = None) -> List[Finding]:
    findings: List[Finding] = []
    for det in detector_module.REGISTRY:
        if only and det.id not in only:
            continue
        scope = getattr(det, "scope", "function")
        if scope == "file":
            for sol in files:
                findings.extend(det.run_file(sol))
            continue
        for sol in files:
            for contract in sol.contracts:
                ctx = detector_module.Ctx(file=sol, contract=contract)
                if scope == "contract":
                    findings.extend(det.run_contract(ctx))
                else:
                    findings.extend(det.run(ctx))
    return _dedupe(findings)


# Detectors whose finding is a property of the whole run, not of one location:
# one floating pragma or one pre-0.8 compiler is the same message however many
# files carry it.
_ONE_PER_RUN = {"BA-020"}


def _dedupe(findings: Iterable[Finding]) -> List[Finding]:
    seen: Dict[Tuple[str, ...], Finding] = {}
    for finding in findings:
        if finding.detector in _ONE_PER_RUN:
            key: Tuple[str, ...] = (finding.detector, finding.title)
        else:
            key = (finding.detector, finding.path, str(finding.line))
        seen.setdefault(key, finding)
    return list(seen.values())


def build_report(
    files: Sequence[SolFile],
    target: Target,
    notes: Sequence[str] = (),
    only: Optional[Set[str]] = None,
) -> Report:
    findings = run_detectors(files, only=only)
    detectors_run = len([d for d in detector_module.REGISTRY if not only or d.id in only])
    return Report(
        target=target,
        files=[sol.path for sol in files],
        findings=findings,
        generated_at=now_utc(),
        tool_version=_version(),
        detectors_run=detectors_run,
        notes=notes,
    )


def _version() -> str:
    from . import __version__

    return __version__


def summary_line(report: Report) -> str:
    counts = report.counts()
    parts = ["%s %d" % (name, counts[name]) for name in ("Critical", "High", "Medium", "Low", "Info") if counts[name]]
    return ", ".join(parts) if parts else "no findings"


def verdict(report: Report) -> str:
    highest = report.max_severity()
    if highest is None:
        return "No issues found by this static analysis pass."
    if highest == Severity.CRITICAL:
        return "Do not deploy. Critical issues are reachable from an external call."
    if highest == Severity.HIGH:
        return "Fix before deploying. At least one High issue is reachable from an external call."
    if highest == Severity.MEDIUM:
        return "No blocking issue found, but the Medium items should be fixed or explicitly accepted."
    return "Only Low and Informational items. Review them before launch."
