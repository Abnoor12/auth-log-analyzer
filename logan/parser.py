"""Turn raw auth.log lines into structured events.

Handles the two timestamp styles you will see on Ubuntu:
  classic syslog:  Dec 16 10:01:02 host sshd[123]: ...
  ISO 8601:        2026-12-16T10:01:02.123456+00:00 host sshd[123]: ...
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator

SYSLOG_TS = r"(?P<syslog_ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"
ISO_TS = r"(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)"
PREFIX = rf"^(?:{SYSLOG_TS}|{ISO_TS}) (?P<host>\S+) sshd\[\d+\]: "

FAILED_RE = re.compile(
    PREFIX + r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
ACCEPTED_RE = re.compile(
    PREFIX + r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
INVALID_USER_RE = re.compile(PREFIX + r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    outcome: str  # "failed" or "accepted"
    user: str
    ip: str
    method: str
    invalid_user: bool = False


def _parse_ts(m: re.Match, year: int) -> datetime:
    if m.group("iso_ts"):
        return datetime.fromisoformat(m.group("iso_ts").replace("Z", "+00:00")).replace(tzinfo=None)
    # syslog lines have no year, so the caller supplies one
    return datetime.strptime(f"{year} {m.group('syslog_ts')}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int = datetime.now().year) -> AuthEvent | None:
    """Return an AuthEvent for a failed or accepted SSH login, else None."""
    line = line.rstrip("\n")
    for regex, outcome in ((FAILED_RE, "failed"), (ACCEPTED_RE, "accepted")):
        m = regex.match(line)
        if m:
            return AuthEvent(
                timestamp=_parse_ts(m, year),
                host=m.group("host"),
                outcome=outcome,
                user=m.group("user"),
                ip=m.group("ip"),
                method=m.group("method"),
                invalid_user="invalid user" in line,
            )
    return None


def parse_lines(lines: Iterable[str], year: int = datetime.now().year) -> Iterator[AuthEvent]:
    for line in lines:
        event = parse_line(line, year)
        if event is not None:
            yield event
