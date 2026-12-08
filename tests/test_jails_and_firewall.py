"""Tests for jail pattern matching, timestamp parsing, and firewall backends."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from log_fail2ban_blocker.config import is_whitelisted
from log_fail2ban_blocker.services.firewall import (
    DryRunBlocklistBackend,
    build_iptables_commands,
    build_nftables_commands,
)
from log_fail2ban_blocker.services.jails import JailMatcher, default_jails


def test_jail_matcher_parses_sshd_pam_and_nginx_lines() -> None:
    matcher = JailMatcher(default_jails())
    now = datetime(2026, 5, 10, 12, 0, 0, tzinfo=UTC)

    ssh_line = (
        "May 10 11:55:00 host sshd[421]: Failed password for invalid user admin "
        "from 203.0.113.55 port 55112 ssh2"
    )
    m_ssh = matcher.match_line(ssh_line, default_time=now)
    assert m_ssh is not None
    assert m_ssh.jail == "sshd"
    assert m_ssh.ip == "203.0.113.55"
    assert m_ssh.username == "admin"

    nginx_line = '198.51.100.77 - bob [10/May/2026:11:56:00 +0000] "GET /admin HTTP/1.1" 401 188'
    m_nginx = matcher.match_line(nginx_line, default_time=now)
    assert m_nginx is not None
    assert m_nginx.jail == "nginx-http-auth"
    assert m_nginx.ip == "198.51.100.77"
    assert m_nginx.username == "bob"

    pam_line = "2026-05-10T11:57:00Z box sudo: authentication failure; rhost=2001:db8::9 user=root"
    m_pam = matcher.match_line(pam_line, default_time=now)
    assert m_pam is not None
    assert m_pam.jail == "pam-auth"
    assert m_pam.ip == "2001:db8::9"


def test_whitelist_cidr_and_dryrun_blocklist(tmp_path: Path) -> None:
    assert is_whitelisted("127.0.0.1", ["127.0.0.0/8"]) is True
    assert is_whitelisted("10.20.30.40", ["10.20.0.0/16"]) is True
    assert is_whitelisted("203.0.113.10", ["10.20.0.0/16"]) is False

    backend = DryRunBlocklistBackend(tmp_path / "blocked.json")
    cmds = backend.ban_ip("203.0.113.10", "sshd")
    assert cmds == ["iptables -A INPUT -s 203.0.113.10 -j DROP"]
    assert backend.list_blocked_ips() == ["203.0.113.10"]

    unban_cmds = backend.unban_ip("203.0.113.10", "sshd")
    assert unban_cmds == ["iptables -D INPUT -s 203.0.113.10 -j DROP"]
    assert backend.list_blocked_ips() == []

    assert build_iptables_commands("2001:db8::1", "ban")[0].startswith("ip6tables -A")
    assert "f2b_ip6" in build_nftables_commands("2001:db8::1", "ban")[0]
