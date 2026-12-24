"""Command line interface.

    python -m baseaudit audit 0xADDRESS --out reports
    python -m baseaudit scan contracts/ --format md,json
    python -m baseaudit detectors
    python -m baseaudit selftest
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from typing import List, Optional, Sequence, Set

from . import __version__
from .detectors import detector_metadata
from .engine import SourceFile, build_report, load_paths, parse_sources, summary_line
from .fetch import CHAIN_NAMES, FetchError, fetch_contract, materialise
from .model import Severity, Target
from .report import RENDERERS

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _severity_choices() -> List[str]:
    return ["critical", "high", "medium", "low", "info", "none"]


def _fail_threshold(value: str) -> Optional[Severity]:
    if value == "none":
        return None
    return Severity.parse(value)


def _formats(value: str) -> List[str]:
    chosen = [item.strip().lower() for item in value.split(",") if item.strip()]
    unknown = [item for item in chosen if item not in RENDERERS]
    if unknown:
        raise argparse.ArgumentTypeError("unknown format(s): %s (use md, json, sarif)" % ", ".join(unknown))
    return chosen or ["md"]


def _only(value: Optional[str]) -> Optional[Set[str]]:
    if not value:
        return None
    return {item.strip().upper() for item in value.split(",") if item.strip()}


def _write_outputs(report, out_dir: str, formats: Sequence[str], label: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    written = []
    for fmt in formats:
        path = os.path.join(out_dir, "%s-%s.%s" % (label, stamp, fmt))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(RENDERERS[fmt](report))
        written.append(path)
    return written


def _report_and_exit(report, args) -> int:
    label = args.label or (report.target.address[:10] if report.target.address else "scan")
    formats = args.format if isinstance(args.format, list) else _formats(args.format)
    paths = _write_outputs(report, args.out, formats, label)
    print("base-contract-auditor %s" % __version__)
    print("target: %s" % (report.target.address or ", ".join(report.files[:3])))
    print("findings: %s" % summary_line(report))
    print("risk score: %d/100" % report.risk_score())
    for path in paths:
        print("report: %s" % path)
    threshold = _fail_threshold(args.fail_on)
    if threshold is not None and report.gate(threshold):
        print("gate: FAIL (findings at or above %s)" % threshold.label)
        return EXIT_FINDINGS
    print("gate: pass")
    return EXIT_OK


def cmd_audit(args) -> int:
    try:
        contract = fetch_contract(args.address, chain_id=args.chain, api_key=args.api_key, prefer=args.provider)
    except FetchError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR

    files: List[SourceFile] = []
    notes: List[str] = []
    seen_content = set()
    duplicates = 0
    for path, content in sorted(contract.sources.items()):
        if not path.endswith(".sol"):
            continue
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if digest in seen_content:
            duplicates += 1
            continue
        seen_content.add(digest)
        safe = re.sub(r"[^A-Za-z0-9._/-]", "_", path).lstrip("/")
        files.append(SourceFile(safe, content))
    if duplicates:
        notes.append("%d duplicate source paths collapsed (the explorer returned the same file under several prefixes)" % duplicates)
    if not files:
        print("error: verified source contained no .sol files", file=sys.stderr)
        return EXIT_ERROR
    if args.sources_dir:
        materialise(contract, args.sources_dir)
        notes.append("sources written to %s" % args.sources_dir)

    proxy_info = contract.proxy
    if args.follow_proxy and contract.implementation:
        try:
            implementation = fetch_contract(contract.implementation, chain_id=args.chain, api_key=args.api_key, prefer=args.provider)
            for path, content in sorted(implementation.sources.items()):
                if not path.endswith(".sol"):
                    continue
                safe = "implementation/" + re.sub(r"[^A-Za-z0-9._/-]", "_", path).lstrip("/")
                files.append(SourceFile(safe, content))
            notes.append("proxy followed: implementation %s included" % contract.implementation)
            if args.sources_dir:
                materialise(implementation, os.path.join(args.sources_dir, "implementation"))
        except FetchError as exc:
            notes.append("proxy implementation could not be fetched: %s" % exc)

    target = Target(
        kind="address",
        address=contract.address,
        chain_id=contract.chain_id,
        chain_name=CHAIN_NAMES.get(contract.chain_id, "chain %d" % contract.chain_id),
        label=args.label or "%s on %s" % (contract.name or contract.address, CHAIN_NAMES.get(contract.chain_id, contract.chain_id)),
        verified=True,
        verification_source=contract.source,
        compiler=contract.compiler,
        proxy=proxy_info,
    )
    report = build_report(parse_sources(files), target, notes=notes, only=_only(args.only))
    return _report_and_exit(report, args)


def cmd_scan(args) -> int:
    try:
        files = load_paths(args.paths)
    except FileNotFoundError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    target = Target(kind="files", chain_id=args.chain, chain_name=CHAIN_NAMES.get(args.chain, "chain %d" % args.chain),
                    label=args.label or ", ".join(args.paths[:2]))
    report = build_report(parse_sources(files), target, only=_only(args.only))
    return _report_and_exit(report, args)


def cmd_detectors(args) -> int:
    metadata = detector_metadata()
    if args.json:
        import json

        print(json.dumps(metadata, indent=2))
        return EXIT_OK
    print("%-7s %-11s %s" % ("ID", "SEVERITY", "CHECK"))
    for item in metadata:
        print("%-7s %-11s %s" % (item["id"], item["severity"], item["title"]))
    print("\n%d detectors" % len(metadata))
    return EXIT_OK


def cmd_selftest(args) -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tests = os.path.join(root, "tests")
    if not os.path.isdir(tests):
        print("error: tests directory not found next to the package", file=sys.stderr)
        return EXIT_ERROR
    return subprocess.call([sys.executable, "-m", "unittest", "discover", "-s", tests, "-t", root, "-v"])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="baseaudit", description="Static security review for Solidity contracts on Base.")
    parser.add_argument("--version", action="version", version="base-contract-auditor %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add_report_flags(target: argparse.ArgumentParser) -> None:
        target.add_argument("--out", default="reports", help="directory for the report files (default: reports)")
        target.add_argument("--format", default="md", type=_formats, help="comma separated: md,json,sarif")
        target.add_argument("--fail-on", default="high", choices=_severity_choices(),
                            help="exit 1 when a finding at or above this severity exists (default: high)")
        target.add_argument("--only", default=None, help="comma separated detector ids to run, e.g. BA-001,BA-004")
        target.add_argument("--label", default=None, help="name used in the report title and file names")
        target.add_argument("--chain", default=8453, type=int, help="chain id (default 8453, Base mainnet)")

    audit = sub.add_parser("audit", help="fetch verified source for an address and audit it")
    audit.add_argument("address", help="contract address (0x...)")
    audit.add_argument("--provider", default="sourcify", choices=["sourcify", "etherscan"],
                       help="which explorer to try first (default: sourcify, no API key needed)")
    audit.add_argument("--api-key", default=None, help="Etherscan/Basescan key for the fallback (or set ETHERSCAN_API_KEY)")
    audit.add_argument("--follow-proxy", action="store_true", help="also fetch and audit the implementation of an EIP-1967 proxy")
    audit.add_argument("--sources-dir", default=None, help="keep the fetched sources in this directory")
    add_report_flags(audit)
    audit.set_defaults(func=cmd_audit)

    scan = sub.add_parser("scan", help="audit local .sol files or a directory")
    scan.add_argument("paths", nargs="+")
    add_report_flags(scan)
    scan.set_defaults(func=cmd_scan)

    dets = sub.add_parser("detectors", help="list the detectors")
    dets.add_argument("--json", action="store_true")
    dets.set_defaults(func=cmd_detectors)

    self_test = sub.add_parser("selftest", help="run the bundled test suite")
    self_test.set_defaults(func=cmd_selftest)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
