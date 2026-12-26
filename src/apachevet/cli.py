"""Command line entry point for apachevet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Tuple

from .conf import ConfError
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse, sort_findings


def classify(path: str) -> str:
    name = os.path.basename(path).lower()
    if name.endswith(".conf") or name.startswith("httpd") or name in ("apache2.conf", ".htaccess"):
        return "conf"
    return "unknown"


def expand_targets(targets: List[str]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for target in targets:
        if os.path.isdir(target):
            for name in sorted(os.listdir(target)):
                full = os.path.join(target, name)
                if not os.path.isfile(full):
                    continue
                kind = classify(full)
                if kind != "unknown":
                    pairs.append((full, kind))
            continue
        pairs.append((target, classify(target)))
    unique: List[Tuple[str, str]] = []
    for pair in pairs:
        if pair not in unique:
            unique.append(pair)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apachevet",
        description=(
            "Static review of Apache httpd configuration files: open proxying, "
            "exposed server-status, weak TLS, directory listing and more."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="httpd.conf / *.conf files or a directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<32} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("apachevet: no httpd.conf or *.conf files found", file=sys.stderr)
        return 2

    findings = []
    scanned = 0
    for path, kind in targets:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"apachevet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        try:
            file_findings = analyse(text)
        except ConfError as exc:
            print(f"apachevet: {path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        for finding in file_findings:
            finding.source = os.path.basename(path)
            findings.append(finding)

    if scanned == 0:
        print("apachevet: no readable files", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
