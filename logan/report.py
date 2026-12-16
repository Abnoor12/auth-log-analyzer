"""Turn findings into a short text report. THIS FILE IS YOURS TO WRITE."""
from __future__ import annotations

from logan.detect import Finding


def render_text(findings: list[Finding], total_events: int) -> str:
    """Return a plain-text report.

    Must include, at minimum (the tests check for these):
      - the total number of events parsed
      - one line per flagged IP with its failed_count
      - the word "COMPROMISED" on the line of any IP with later_success=True
      - "No brute-force activity found." when findings is empty
    """
    raise NotImplementedError("TODO(Abdul): step 3")
