from datetime import timedelta

from logan.detect import count_failures_by_ip, find_bruteforce


def test_count_failures_by_ip(sample_events):
    assert count_failures_by_ip(sample_events) == {
        "192.0.2.10": 1,
        "203.0.113.50": 8,
        "198.51.100.23": 6,
    }


def test_fast_attack_is_flagged(sample_events):
    findings = find_bruteforce(sample_events, threshold=5, window=timedelta(minutes=10))
    assert [f.ip for f in findings] == ["203.0.113.50"]
    f = findings[0]
    assert f.failed_count == 8
    assert "postgres" in f.users_tried


def test_success_after_failures_is_marked(sample_events):
    (f,) = find_bruteforce(sample_events)
    assert f.later_success is True


def test_slow_attack_needs_wider_window(sample_events):
    # 198.51.100.23 fails every 25 minutes: invisible at 10 min, caught at 3 hours
    ips = {f.ip for f in find_bruteforce(sample_events, threshold=5, window=timedelta(hours=3))}
    assert ips == {"203.0.113.50", "198.51.100.23"}


def test_legit_typo_is_not_flagged(sample_events):
    ips = {f.ip for f in find_bruteforce(sample_events, threshold=2, window=timedelta(minutes=10))}
    assert "192.0.2.10" not in ips


def test_sorted_by_count(sample_events):
    findings = find_bruteforce(sample_events, threshold=5, window=timedelta(hours=3))
    assert [f.failed_count for f in findings] == sorted((f.failed_count for f in findings), reverse=True)
