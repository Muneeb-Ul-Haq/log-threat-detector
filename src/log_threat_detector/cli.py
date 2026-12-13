"""Command-line interface: ``python -m log_threat_detector scan <logs...>``."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .detectors import Finding, SEVERITY_ORDER, run_all
from .parsers import parse_lines


def _render_text(findings: list[Finding], parsed: int, skipped: int) -> str:
    lines = [
        "Log Threat Detector — scan summary",
        f"Parsed events: {parsed}   Skipped lines: {skipped}   "
        f"Findings: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("No attack patterns detected.")
        return "\n".join(lines)

    counts = Counter(f.severity for f in findings)
    lines.append(
        "By severity: "
        + ", ".join(
            f"{sev}={counts[sev]}"
            for sev in sorted(counts, key=lambda s: SEVERITY_ORDER[s])
        )
    )
    current = None
    for finding in findings:
        if finding.severity != current:
            current = finding.severity
            lines += ["", f"=== {current.upper()} ==="]
        lines += [
            "",
            f"[{finding.severity.upper()}] {finding.title} — {finding.ip} "
            f"(rule: {finding.rule}, evidence: {finding.evidence_count})",
            f"  {finding.details}",
        ]
        if finding.first_seen and finding.last_seen:
            lines.append(
                f"  Window: {finding.first_seen.isoformat()} → "
                f"{finding.last_seen.isoformat()}"
            )
        for sample in finding.samples:
            lines.append(f"  sample: {sample}")
        lines.append(f"  Action: {finding.recommendation}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-threat-detector",
        description=(
            "Analyze Apache/Nginx access logs and SSH auth logs and flag "
            "attack patterns (brute force, credential stuffing, web probes, "
            "scanning) for SOC-style triage."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan one or more log files")
    scan.add_argument("files", nargs="+", help="Log files (access and/or auth, mixed is fine)")
    scan.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="Time window for burst detections (default: 10)",
    )
    scan.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts / distinct usernames that trigger auth alerts (default: 5)",
    )
    scan.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.threshold < 1 or args.window_minutes < 1:
        print("error: --threshold and --window-minutes must be >= 1", file=sys.stderr)
        return 2

    events = []
    skipped = 0
    for name in args.files:
        path = Path(name)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read {name}: {exc.strerror or exc}", file=sys.stderr)
            return 2
        file_events, file_skipped = parse_lines(text.splitlines())
        events.extend(file_events)
        skipped += file_skipped
    events.sort(key=lambda e: e.timestamp)

    findings = run_all(
        events, threshold=args.threshold, window_minutes=args.window_minutes
    )

    if args.format == "json":
        print(
            json.dumps(
                {
                    "summary": {
                        "parsed_events": len(events),
                        "skipped_lines": skipped,
                        "findings": len(findings),
                        "by_severity": dict(Counter(f.severity for f in findings)),
                    },
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        print(_render_text(findings, len(events), skipped))

    # CI/SIEM-friendly: fail the step when something needs attention now.
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
