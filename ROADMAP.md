# Roadmap

Check items off as you finish them. Each one is a commit (or a few).

## v0.1: works end to end (target: early March 2027)
- [ ] Set up: `python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"`
- [ ] Read `logan/parser.py` line by line until you can explain each regex group
- [ ] Step 1: `count_failures_by_ip` in `logan/detect.py` (`pytest tests/test_detect.py::test_count_failures_by_ip`)
- [ ] Step 2: `find_bruteforce` (sliding window). All of `tests/test_detect.py` green
- [ ] Step 3: `render_text` in `logan/report.py`. All tests green
- [ ] Run it: `logan samples/auth.log` and paste the output into the README
- [ ] Run it on a real auth.log from your SOC lab VM (`/var/log/auth.log`). Redact anything personal first

## v0.2: threat intel enrichment
- [ ] `--enrich` flag: look up each flagged IP on AbuseIPDB (free API key, read from the `ABUSEIPDB_KEY` env var, never committed)
- [ ] Cache lookups so repeated runs don't burn the free quota
- [ ] Unit test the enrichment with a fake HTTP response (no network in tests)

## v0.3: output formats and CI
- [ ] `--json` output so other tools (or Wazuh) can consume it
- [ ] GitHub Actions workflow that runs pytest on every push (green badge in README)
- [ ] Support nginx/Apache access logs: flag IPs with lots of 401/403/404s

## Ideas for later
- Geolocate IPs (offline GeoLite2 DB)
- Map findings to MITRE ATT&CK T1110 (Brute Force) in the report
