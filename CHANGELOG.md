# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `log-fail2ban-blocker` (Fail2ban clone).
- Added built-in SSH, Nginx/HTTP 401, and PAM authentication jail regex matchers.
- Added sliding-window brute-force tracker with recidive ban escalation and CIDR whitelisting.
- Added SQLite audit store, safe dry-run JSON blocklist backend, and iptables/nftables command generator.
- Added Typer/Rich CLI (`scan`, `watch`, `status`, `unban`, `generate-sample`, `serve`) and FastAPI web UI.
