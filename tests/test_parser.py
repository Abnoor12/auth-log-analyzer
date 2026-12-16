from datetime import datetime

from logan.parser import parse_line


def test_failed_invalid_user():
    e = parse_line("Dec 16 09:30:12 lab-vm sshd[1201]: Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2", 2026)
    assert e.outcome == "failed"
    assert e.user == "admin"
    assert e.ip == "203.0.113.50"
    assert e.invalid_user is True
    assert e.timestamp == datetime(2026, 12, 16, 9, 30, 12)


def test_accepted_publickey():
    e = parse_line("Dec 16 13:00:00 lab-vm sshd[1500]: Accepted publickey for abdul from 192.0.2.10 port 50200 ssh2: ED25519 SHA256:x", 2026)
    assert e.outcome == "accepted" and e.method == "publickey" and e.user == "abdul"


def test_iso_timestamp():
    e = parse_line("2026-12-16T09:30:00.123456+00:00 lab-vm sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2")
    assert e.timestamp == datetime(2026, 12, 16, 9, 30, 0, 123456)


def test_ipv6():
    e = parse_line("Dec 16 09:30:00 lab-vm sshd[1]: Failed password for root from 2001:db8::1 port 1 ssh2", 2026)
    assert e.ip == "2001:db8::1"


def test_noise_is_ignored():
    assert parse_line("Dec 16 09:00:00 lab-vm CRON[1]: pam_unix(cron:session): session opened") is None
    assert parse_line("Dec 16 09:30:12 lab-vm sshd[1201]: Invalid user admin from 203.0.113.50 port 40001") is None


def test_sample_counts(sample_events):
    assert sum(e.outcome == "failed" for e in sample_events) == 15
    assert sum(e.outcome == "accepted" for e in sample_events) == 3
