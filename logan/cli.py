"""Command-line entry point: `python -m logan.cli samples/auth.log`."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta

from logan.detect import find_bruteforce
from logan.parser import parse_lines
from logan.report import render_text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Flag brute-force SSH attempts in an auth log.")
    p.add_argument("logfile", help="path to auth.log (use - for stdin)")
    p.add_argument("--threshold", type=int, default=5, help="failures that trigger a flag (default 5)")
    p.add_argument("--window", type=int, default=10, help="window in minutes (default 10)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps")
    args = p.parse_args(argv)

    fh = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    with fh:
        events = list(parse_lines(fh, args.year))

    findings = find_bruteforce(events, args.threshold, timedelta(minutes=args.window))
    print(render_text(findings, total_events=len(events)))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
