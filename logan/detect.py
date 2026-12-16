"""Detection logic. THIS FILE IS YOURS TO WRITE.

Run `pytest tests/test_detect.py -v` and make the tests pass.
Don't look up a finished solution: the point is that you can explain
every line in an interview.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

from logan.parser import AuthEvent


@dataclass
class Finding:
    ip: str
    failed_count: int
    first_seen: datetime
    last_seen: datetime
    users_tried: set[str]
    later_success: bool  # did this IP log in successfully after failing?


def count_failures_by_ip(events: Iterable[AuthEvent]) -> dict[str, int]:
    """Return {ip: number_of_failed_logins}.

    Hint: loop over events, skip anything that isn't outcome == "failed",
    and use a dict (or collections.Counter) to count.
    """
    raise NotImplementedError("TODO(Abdul): step 1")


def find_bruteforce(
    events: Iterable[AuthEvent],
    threshold: int = 5,
    window: timedelta = timedelta(minutes=10),
) -> list[Finding]:
    """Flag IPs with >= `threshold` failed logins inside any `window`.

    Steps:
      1. Group failed events by IP (keep them sorted by timestamp).
      2. Slide a window over each IP's timestamps: if any run of
         `threshold` failures fits inside `window`, the IP is flagged.
      3. For flagged IPs, set later_success=True if the same IP has an
         "accepted" event after its first failure. That is the scary case:
         a brute force that worked.
      4. Return findings sorted by failed_count, highest first.
    """
    raise NotImplementedError("TODO(Abdul): step 2")
