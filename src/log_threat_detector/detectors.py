"""Detection rules over normalized log events.

Every rule is a pure function of the event list, which keeps the rules easy
to unit-test and easy to reason about during triage: a finding always names
the source IP, the evidence count behind it, and a concrete next step.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .parsers import Event

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    severity: str  # critical | high | medium | low
    ip: str
    title: str
    evidence_count: int
    details: str
    recommendation: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    samples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "ip": self.ip,
            "title": self.title,
            "evidence_count": self.evidence_count,
            "details": self.details,
            "recommendation": self.recommendation,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "samples": self.samples,
        }


def _by_ip(events: list[Event], kind: str) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind == kind:
            grouped[event.ip].append(event)
    for group in grouped.values():
        group.sort(key=lambda e: e.timestamp)
    return grouped


def _max_in_window(events: list[Event], window: timedelta) -> tuple[int, list[Event]]:
    """Largest number of events inside any sliding window, with that slice."""
    best: list[Event] = []
    left = 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > window:
            left += 1
        current = events[left : right + 1]
        if len(current) > len(best):
            best = current
    return len(best), best


# --------------------------------------------------------------------------
# Authentication attacks
# --------------------------------------------------------------------------

def detect_brute_force(
    events: list[Event], *, threshold: int, window: timedelta
) -> list[Finding]:
    findings = []
    for ip, failures in _by_ip(events, "auth_failure").items():
        count, burst = _max_in_window(failures, window)
        if count < threshold:
            continue
        users = sorted({e.username for e in burst if e.username})
        findings.append(
            Finding(
                rule="ssh_brute_force",
                severity="critical" if count >= 2 * threshold else "high",
                ip=ip,
                title="SSH brute-force login attempts",
                evidence_count=count,
                details=(
                    f"{count} failed password attempts within "
                    f"{int(window.total_seconds() // 60)} minutes "
                    f"({len(failures)} failures total from this IP); "
                    f"targeted usernames: {', '.join(users[:8])}"
                    + ("…" if len(users) > 8 else "")
                ),
                recommendation=(
                    "Block or rate-limit this IP (fail2ban/firewall), disable "
                    "password authentication, and require key-based SSH login."
                ),
                first_seen=burst[0].timestamp,
                last_seen=burst[-1].timestamp,
            )
        )
    return findings


def detect_credential_stuffing(
    events: list[Event], *, threshold: int, window: timedelta
) -> list[Finding]:
    findings = []
    for ip, failures in _by_ip(events, "auth_failure").items():
        # Sliding window over distinct usernames.
        best_users: set[str] = set()
        best_slice: list[Event] = []
        left = 0
        for right, event in enumerate(failures):
            while event.timestamp - failures[left].timestamp > window:
                left += 1
            current = failures[left : right + 1]
            users = {e.username for e in current if e.username}
            if len(users) > len(best_users):
                best_users, best_slice = users, current
        if len(best_users) < threshold:
            continue
        findings.append(
            Finding(
                rule="credential_stuffing",
                severity="high",
                ip=ip,
                title="Credential stuffing (many usernames, one IP)",
                evidence_count=len(best_users),
                details=(
                    f"{len(best_users)} distinct usernames tried from one IP "
                    f"within {int(window.total_seconds() // 60)} minutes: "
                    f"{', '.join(sorted(best_users)[:10])}"
                    + ("…" if len(best_users) > 10 else "")
                ),
                recommendation=(
                    "Block the IP, force password resets for targeted "
                    "accounts that exist, and enable MFA / key-only login."
                ),
                first_seen=best_slice[0].timestamp,
                last_seen=best_slice[-1].timestamp,
            )
        )
    return findings


def detect_success_after_failures(
    events: list[Event], *, threshold: int, window: timedelta
) -> list[Finding]:
    findings = []
    failures_by_ip = _by_ip(events, "auth_failure")
    for success in (e for e in events if e.kind == "auth_success"):
        prior = [
            f
            for f in failures_by_ip.get(success.ip, [])
            if success.timestamp - window <= f.timestamp < success.timestamp
        ]
        if len(prior) < threshold:
            continue
        findings.append(
            Finding(
                rule="success_after_brute_force",
                severity="critical",
                ip=success.ip,
                title="Successful login after repeated failures",
                evidence_count=len(prior),
                details=(
                    f"User '{success.username}' logged in successfully from "
                    f"this IP after {len(prior)} failed attempts in the "
                    f"preceding {int(window.total_seconds() // 60)} minutes. "
                    "This may be a compromised account."
                ),
                recommendation=(
                    "Treat as a potential breach: lock/reset the account, "
                    "review session activity and authorized_keys, and check "
                    "for persistence before re-enabling access."
                ),
                first_seen=prior[0].timestamp,
                last_seen=success.timestamp,
            )
        )
    return findings


# --------------------------------------------------------------------------
# Web attack probes
# --------------------------------------------------------------------------

_WEB_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    (
        "sql_injection",
        "SQL injection probe",
        re.compile(
            r"(union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|"
            r"\bor\s+1\s*=\s*1\b|drop\s+table|information_schema|"
            r"sleep\s*\(|benchmark\s*\(|;\s*--)",
            re.IGNORECASE,
        ),
    ),
    (
        "xss",
        "Cross-site scripting (XSS) probe",
        re.compile(
            r"(<\s*script|onerror\s*=|onload\s*=|javascript\s*:|alert\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal",
        "Path traversal probe",
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.IGNORECASE),
    ),
    (
        "sensitive_path",
        "Sensitive path probing",
        re.compile(
            r"(/\.env\b|/\.git(/|\b)|/wp-admin\b|/wp-login\.php|"
            r"/phpmyadmin\b|/\.aws(/|\b)|/\.ssh(/|\b)|/config\.php\b|"
            r"/backup\.(sql|zip|tar))",
            re.IGNORECASE,
        ),
    ),
]


def _decoded(path: str) -> str:
    """URL-decode repeatedly so %252e%252e%252f cannot hide traversal."""
    decoded = path
    for _ in range(3):
        nxt = unquote_plus(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def detect_web_probes(events: list[Event]) -> list[Finding]:
    per_ip: dict[str, list[tuple[Event, str, str]]] = defaultdict(list)
    for event in events:
        if event.kind != "http" or not event.path:
            continue
        decoded = _decoded(event.path)
        for category, label, pattern in _WEB_PATTERNS:
            if pattern.search(decoded):
                per_ip[event.ip].append((event, category, label))
                break  # one category per request is enough evidence

    findings = []
    for ip, hits in per_ip.items():
        categories = Counter(label for _, _, label in hits)
        severity = "high" if len(hits) >= 3 or len(categories) >= 2 else "medium"
        findings.append(
            Finding(
                rule="web_attack_probes",
                severity=severity,
                ip=ip,
                title="Web attack probes in request URLs",
                evidence_count=len(hits),
                details="; ".join(
                    f"{label}: {count}" for label, count in categories.most_common()
                ),
                recommendation=(
                    "Review whether any probe returned 2xx, confirm WAF/"
                    "input-validation coverage for these patterns, and "
                    "consider blocking the IP if probing continues."
                ),
                first_seen=min(e.timestamp for e, _, _ in hits),
                last_seen=max(e.timestamp for e, _, _ in hits),
                samples=[e.path for e, _, _ in hits[:5] if e.path],
            )
        )
    return findings


def detect_scanning(events: list[Event], *, threshold: int) -> list[Finding]:
    findings = []
    min_requests = max(10, threshold * 2)
    for ip, requests in _by_ip(events, "http").items():
        if len(requests) < min_requests:
            continue
        errors = [r for r in requests if r.status and 400 <= r.status < 500]
        rate = len(errors) / len(requests)
        if rate < 0.5:
            continue
        findings.append(
            Finding(
                rule="http_scanning",
                severity="high" if rate >= 0.8 else "medium",
                ip=ip,
                title="High 4xx rate (likely scanning / enumeration)",
                evidence_count=len(errors),
                details=(
                    f"{len(errors)} of {len(requests)} requests returned 4xx "
                    f"({rate:.0%} error rate); status mix: "
                    + ", ".join(
                        f"{code}×{count}"
                        for code, count in Counter(r.status for r in errors).most_common()
                    )
                ),
                recommendation=(
                    "Check which paths were enumerated, ensure nothing "
                    "sensitive is exposed, and rate-limit or block the IP "
                    "if the scan continues."
                ),
                first_seen=requests[0].timestamp,
                last_seen=requests[-1].timestamp,
                samples=[r.path for r in errors[:5] if r.path],
            )
        )
    return findings


def run_all(
    events: list[Event], *, threshold: int = 5, window_minutes: int = 10
) -> list[Finding]:
    window = timedelta(minutes=window_minutes)
    findings = (
        detect_success_after_failures(events, threshold=threshold, window=window)
        + detect_brute_force(events, threshold=threshold, window=window)
        + detect_credential_stuffing(events, threshold=threshold, window=window)
        + detect_web_probes(events)
        + detect_scanning(events, threshold=threshold)
    )
    findings.sort(
        key=lambda f: (SEVERITY_ORDER[f.severity], -f.evidence_count, f.ip)
    )
    return findings
