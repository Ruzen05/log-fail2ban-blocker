# log-fail2ban-blocker

[![CI](https://github.com/Ruzen05/log-fail2ban-blocker/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/log-fail2ban-blocker/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A Fail2ban-inspired intrusion prevention engine written in Python that tails authentication logs (`sshd`, `pam`, `nginx`), detects brute-force bursts over a configurable sliding window, and blocks offending IP addresses with automatic TTL unbanning and recidive escalation.

## Architecture

```mermaid
flowchart LR
    Logs["Auth / HTTP Logs (file tail or API)"] --> Matcher["JailMatcher (sshd, pam-auth, nginx-http-auth)"]
    Matcher --> Whitelist{"CIDR Whitelist?"}
    Whitelist -- Yes --> AuditSkip["Log Whitelist Skip"]
    Whitelist -- No --> Window["Sliding Window Tracker (find_time / max_retry)"]
    Window -- Threshold Exceeded --> Escalator["Recidive TTL Calculator"]
    Escalator --> Firewall["FirewallBackend (DryRun JSON or iptables/nftables)"]
    Escalator --> SQLite["SQLite Ban & Event Store"]
    SQLite --> CLI["Typer + Rich CLI"]
    SQLite --> Web["FastAPI Dashboard & REST API"]
```

## Features

- **Multi-Service Jails**: Built-in regex jails for OpenSSH (`sshd`), PAM/sudo (`pam-auth`), and Nginx 401/403 (`nginx-http-auth`), supporting both IPv4 and IPv6 as well as syslog and ISO-8601 timestamps.
- **Sliding Window & Recidive Escalation**: Bans trigger after `max_retry` failures inside `find_time` seconds, with exponential ban duration multiplication for repeat offenders.
- **Safe Dry-Run Blocklist by Default**: Persists blocked IPs and exact `iptables` / `nftables` commands into a local JSON blocklist (`dry_run=True`), while optionally executing system firewall rules only when explicitly opted in (`--execute`).
- **CIDR Whitelisting**: Protects `127.0.0.1`, `::1`, or custom administrative CIDRs from accidental lockouts.
- **Log Rotation-Aware Tailer & FastAPI Dashboard**: Watch logs continuously (`watch`), ingest log batches via HTTP (`/api/ingest`), inspect active bans, and unban IPs cleanly.

## Quickstart

```bash
uv sync --dev

# Generate a synthetic auth.log containing brute-force attacks and normal traffic
uv run fail2ban-clone generate-sample data/sample_auth.log --attackers 3

# Scan the log file once and ban attackers into data/blocked_ips.json
uv run fail2ban-clone scan data/sample_auth.log

# Inspect active bans
uv run fail2ban-clone status

# Start the web dashboard on http://127.0.0.1:8000
uv run fail2ban-clone serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
