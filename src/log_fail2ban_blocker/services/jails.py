"""Jail definitions and multi-format auth log parsing."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime

from log_fail2ban_blocker.models import FailureMatch, JailConfig

_SYSLOG_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)
_SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b")


def default_jails(
    max_retry: int = 5, find_time: int = 600, ban_time: int = 3600
) -> list[JailConfig]:
    """Return built-in jails for OpenSSH, PAM, and Nginx/HTTP auth logs."""
    return [
        JailConfig(
            name="sshd",
            service="sshd",
            patterns=[
                r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",
                r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",
                r"Disconnected from authenticating user (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+)",
                r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+)",
            ],
            max_retry=max_retry,
            find_time=find_time,
            ban_time=ban_time,
        ),
        JailConfig(
            name="pam-auth",
            service="sudo/pam",
            patterns=[
                r"authentication failure;.*rhost=(?P<ip>[0-9a-fA-F:.]+)"
                r"(?:\s+user=(?P<user>\S+))?",
            ],
            max_retry=max_retry,
            find_time=find_time,
            ban_time=ban_time,
        ),
        JailConfig(
            name="nginx-http-auth",
            service="nginx",
            patterns=[
                r'(?P<ip>[0-9a-fA-F:.]+)\s+-\s+(?P<user>\S+)\s+\[[^\]]+\]\s+"[^"]+"\s+40[13]\b',
                r"no user/password was provided for basic authentication,\s+"
                r"client:\s+(?P<ip>[0-9a-fA-F:.]+)",
            ],
            max_retry=max_retry,
            find_time=find_time,
            ban_time=ban_time,
        ),
    ]


def parse_log_timestamp(line: str, now: datetime | None = None) -> datetime:
    """Extract ISO-8601 or syslog timestamp from the start of a line, falling back to `now`."""
    ref = now or datetime.now(UTC)
    iso_match = _ISO_TS_RE.match(line)
    if iso_match:
        raw_ts = iso_match.group(1).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw_ts)
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            pass

    sys_match = _SYSLOG_TS_RE.match(line)
    if sys_match:
        mon_str, day_s, hh_s, mm_s, ss_s = sys_match.groups()
        month = _SYSLOG_MONTHS.get(mon_str)
        if month is not None:
            try:
                return datetime(
                    ref.year,
                    month,
                    int(day_s),
                    int(hh_s),
                    int(mm_s),
                    int(ss_s),
                    tzinfo=UTC,
                )
            except ValueError:
                pass
    return ref


class JailMatcher:
    """Compiles jail patterns and matches incoming log lines into FailureMatch objects."""

    def __init__(self, jails: list[JailConfig]) -> None:
        self.jails = [j for j in jails if j.enabled]
        self._compiled: list[tuple[JailConfig, list[re.Pattern[str]]]] = [
            (j, [re.compile(p) for p in j.patterns]) for j in self.jails
        ]

    def get_jail(self, name: str) -> JailConfig | None:
        """Look up an enabled jail by name."""
        for jail in self.jails:
            if jail.name == name:
                return jail
        return None

    def match_line(self, line: str, default_time: datetime | None = None) -> FailureMatch | None:
        """Match a single raw log line against configured jails."""
        stripped = line.strip()
        if not stripped:
            return None

        for jail, patterns in self._compiled:
            for pattern in patterns:
                m = pattern.search(stripped)
                if m is None:
                    continue
                raw_ip = m.groupdict().get("ip", "").strip()
                try:
                    normalized_ip = str(ipaddress.ip_address(raw_ip))
                except ValueError:
                    continue
                user = m.groupdict().get("user")
                if user == "-":
                    user = None
                return FailureMatch(
                    ip=normalized_ip,
                    jail=jail.name,
                    service=jail.service,
                    username=user,
                    timestamp=parse_log_timestamp(stripped, now=default_time),
                    raw_line=stripped[:300],
                )
        return None
