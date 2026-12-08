"""Module entrypoint for `python -m log_fail2ban_blocker`."""

from __future__ import annotations

from log_fail2ban_blocker.cli import app

if __name__ == "__main__":
    app()
