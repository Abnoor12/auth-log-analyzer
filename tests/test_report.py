from datetime import timedelta

from logan.detect import find_bruteforce
from logan.report import render_text


def test_report_lists_flagged_ip(sample_events):
    out = render_text(find_bruteforce(sample_events), total_events=len(sample_events))
    assert "203.0.113.50" in out
    assert "8" in out
    assert str(len(sample_events)) in out


def test_report_flags_compromise(sample_events):
    out = render_text(find_bruteforce(sample_events), total_events=len(sample_events))
    line = next(l for l in out.splitlines() if "203.0.113.50" in l)
    assert "COMPROMISED" in line


def test_report_empty():
    assert "No brute-force activity found." in render_text([], total_events=0)
