"""Tests for sliding-window brute-force detection, ban expiry, recidive, and API/CLI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from log_fail2ban_blocker.cli import app as cli_app
from log_fail2ban_blocker.config import GuardConfig
from log_fail2ban_blocker.services.engine import Fail2BanEngine, generate_sample_auth_log
from log_fail2ban_blocker.web import create_web_app


def test_sliding_window_ban_expiry_and_recidive(tmp_path: Path) -> None:
    clock = [datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)]

    def now_fn() -> datetime:
        return clock[0]

    cfg = GuardConfig(
        db_path=tmp_path / "f2b.db",
        blocklist_path=tmp_path / "blocked.json",
        max_retry=3,
        find_time=60,
        ban_time=120,
        dry_run=True,
        whitelist=["127.0.0.1", "10.0.0.0/8"],
    )
    engine = Fail2BanEngine(config=cfg, now_fn=now_fn)

    attacker_line = (
        "Jun  1 10:00:00 host sshd[1]: Failed password for root from 203.0.113.8 port 22"
    )
    wl_line = "Jun  1 10:00:00 host sshd[2]: Failed password for dev from 10.1.2.3 port 22"

    # Two failures spaced outside find_time should NOT trigger ban
    engine.ingest_lines([attacker_line, attacker_line, wl_line, wl_line, wl_line])
    assert engine.storage.list_bans(active_only=True) == []

    # Advance 90s (> find_time=60s) so previous attempts expire from sliding window
    clock[0] += timedelta(seconds=90)
    res1 = engine.ingest_lines([attacker_line, attacker_line])
    assert res1.newly_banned == []

    # One more within 60s hits max_retry=3 -> offense #1 (120s ban)
    clock[0] += timedelta(seconds=10)
    res2 = engine.ingest_lines([attacker_line])
    assert res2.newly_banned == ["203.0.113.8"]
    ban1 = engine.storage.get_ban("203.0.113.8")
    assert ban1 is not None and ban1.active is True and ban1.offenses == 1
    assert engine.backend.list_blocked_ips() == ["203.0.113.8"]

    # Advance past 120s ban TTL -> auto-unbanned
    clock[0] += timedelta(seconds=125)
    expired = engine.expire_bans()
    assert expired == ["203.0.113.8"]
    assert engine.backend.list_blocked_ips() == []

    # Re-offend 3 times -> offense #2 gets escalated 2x duration (240s)
    res3 = engine.ingest_lines([attacker_line, attacker_line, attacker_line])
    assert res3.newly_banned == ["203.0.113.8"]
    ban2 = engine.storage.get_ban("203.0.113.8")
    assert ban2 is not None and ban2.offenses == 2
    assert (ban2.expires_at - ban2.banned_at) == timedelta(seconds=240)


def test_file_watch_web_api_and_cli(tmp_path: Path) -> None:
    sample_log = generate_sample_auth_log(tmp_path / "auth.log", attacker_ips=2)
    cfg = GuardConfig(
        db_path=tmp_path / "web.db",
        blocklist_path=tmp_path / "web_blocked.json",
        max_retry=5,
        find_time=600,
        ban_time=3600,
        dry_run=True,
    )
    engine = Fail2BanEngine(config=cfg)
    summary = engine.watch_file(sample_log, poll_interval=0.01, max_cycles=1)
    assert len(summary.newly_banned) == 2
    assert "127.0.0.1" not in summary.newly_banned

    web_app = create_web_app(config=cfg)
    client = TestClient(web_app)
    dash = client.get("/")
    assert dash.status_code == 200
    assert "203.0.113.11" in dash.text

    bans_resp = client.get("/api/bans").json()
    assert bans_resp["count"] == 2

    unban_resp = client.post("/api/bans/203.0.113.11/unban")
    assert unban_resp.status_code == 200
    assert unban_resp.json()["status"] == "unbanned"

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "status",
            "--db-path",
            str(cfg.db_path),
            "--blocklist-path",
            str(cfg.blocklist_path),
        ],
    )
    assert res.exit_code == 0
    assert "203.0.113.12" in res.output
