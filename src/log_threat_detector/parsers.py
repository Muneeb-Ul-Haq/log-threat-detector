"""Parsers for Apache/Nginx combined access logs and SSH/auth.log lines.

Both parsers are deliberately small and dependency-free. A line that matches
neither format returns ``None`` so the caller can count and skip it instead of
crashing on the inevitable odd line in a real log file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

# 203.0.113.10 - alice [13/Dec/2026:10:15:01 +0000] "GET / HTTP/1.1" 200 1234 "-" "curl/8.0"
_ACCESS_RE = re.compile(
    r"^(?P<ip>\S+) \S+ (?P<user>\S+) "
    r"\[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "[^"]*" "[^"]*")?\s*$'
)

# Dec 13 10:15:01 server sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2
# Dec 13 10:16:02 server sshd[1234]: Accepted password for alice from 198.51.100.7 port 51235 ssh2
_AUTH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd(?:\[\d+\])?: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)

_ACCESS_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class Event:
    """One normalized log event from either supported format."""

    source: str  # "access" or "auth"
    ip: str
    timestamp: datetime
    kind: str  # "http", "auth_failure", or "auth_success"
    username: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None


def parse_access_line(line: str) -> Event | None:
    match = _ACCESS_RE.match(line.strip())
    if not match:
        return None
    try:
        timestamp = datetime.strptime(match.group("time"), _ACCESS_TIME_FORMAT)
    except ValueError:
        return None
    user = match.group("user")
    return Event(
        source="access",
        ip=match.group("ip"),
        timestamp=timestamp,
        kind="http",
        username=None if user == "-" else user,
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
    )


def parse_auth_line(line: str, *, year: int | None = None) -> Event | None:
    """Parse an sshd password line.

    Classic syslog timestamps carry no year, so the current UTC year is
    assumed unless ``year`` is given. Only relative spacing between events
    matters for the detectors, so this is safe for window calculations
    within a single log file.
    """
    match = _AUTH_RE.match(line.strip())
    if not match:
        return None
    stamp = (
        f"{match.group('month')} {match.group('day')} {match.group('clock')} "
        f"{year or datetime.now(timezone.utc).year}"
    )
    try:
        timestamp = datetime.strptime(stamp, "%b %d %H:%M:%S %Y").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None
    return Event(
        source="auth",
        ip=match.group("ip"),
        timestamp=timestamp,
        kind="auth_failure" if match.group("result") == "Failed" else "auth_success",
        username=match.group("user"),
    )


def parse_line(line: str) -> Event | None:
    """Auto-detect the format of a single log line."""
    if not line.strip():
        return None
    return parse_access_line(line) or parse_auth_line(line)


def parse_lines(lines) -> tuple[list[Event], int]:
    """Parse an iterable of lines, returning (events, skipped_count)."""
    events: list[Event] = []
    skipped = 0
    for line in lines:
        if not line.strip():
            continue
        event = parse_line(line)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, skipped
