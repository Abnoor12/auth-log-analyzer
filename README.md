# logan: SSH brute-force detector for Linux auth logs

> **Status: in progress.** Parser done; detection and reporting being built. See [ROADMAP.md](ROADMAP.md).

`logan` reads a Linux `auth.log`, finds IP addresses with too many failed SSH logins in a short window, and flags any that later logged in successfully (a brute force that worked).

## Why I built it
SOC analysts spend a lot of time answering "is this IP attacking us, and did it get in?" from raw logs. I wanted to understand how that detection works underneath a SIEM by writing it myself, and to have something I can run against the logs from my [home SOC lab](https://github.com/Abnoor12/home-soc-lab).

## Usage
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
logan samples/auth.log                      # default: 5 failures in 10 minutes
logan samples/auth.log --threshold 5 --window 180   # catch slow attacks too
pytest -v
```
Exit code is `1` when anything is flagged, so it can be used in scripts.

## Sample output
_TODO: paste real output here once v0.1 is done._

## How it works
1. **Parse** (`logan/parser.py`): regexes turn `sshd` lines (classic syslog or ISO timestamps, IPv4 or IPv6) into `AuthEvent` objects. Everything else is ignored.
2. **Detect** (`logan/detect.py`): group failures by IP and slide a time window over them.
3. **Report** (`logan/report.py`): one line per flagged IP, with a `COMPROMISED` marker when a success follows the failures.

`samples/auth.log` is synthetic. It uses the reserved documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and contains a fast attack that succeeds, a slow attack, and a real user mistyping a password once.

## What I learned
_TODO: write this as you go. Tradeoffs in picking a threshold and window, false positives, what a slow attack looks like._

## Tools
Python 3.10+ (standard library only), pytest. Maps to MITRE ATT&CK [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/).
