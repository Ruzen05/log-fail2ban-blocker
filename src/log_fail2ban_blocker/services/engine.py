"""Core sliding-window brute-force detector, ban manager, and log file tailer."""

from __future__ import annotations

import random
import time
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from log_fail2ban_blocker.config import GuardConfig, is_whitelisted
from log_fail2ban_blocker.models import AuditEvent, BanRecord, JailConfig, ProcessSummary
from log_fail2ban_blocker.services.firewall import (
    DryRunBlocklistBackend,
    FirewallBackend,
    SubprocessFirewallBackend,
)
from log_fail2ban_blocker.services.jails import JailMatcher, default_jails
from log_fail2ban_blocker.services.storage import BanStorage


class Fail2BanEngine:
    """Watches auth log streams and bans brute-forcing IPs using sliding windows."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        jails: list[JailConfig] | None = None,
        backend: FirewallBackend | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config or GuardConfig.from_env()
        self.jails = jails or default_jails(
            max_retry=self.config.max_retry,
            find_time=self.config.find_time,
            ban_time=self.config.ban_time,
        )
        self.matcher = JailMatcher(self.jails)
        self.storage = BanStorage(self.config.db_path)
        if backend is not None:
            self.backend = backend
        elif self.config.dry_run:
            self.backend = DryRunBlocklistBackend(
                self.config.blocklist_path, style=self.config.firewall_backend
            )
        else:
            self.backend = SubprocessFirewallBackend(backend=self.config.firewall_backend)
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._attempts: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)

    def ingest_lines(self, lines: list[str], use_log_timestamps: bool = False) -> ProcessSummary:
        """Process raw log lines, enforce sliding-window bans, and expire old bans."""
        summary = ProcessSummary()
        now = self._now()
        summary.expired_unbanned.extend(self.expire_bans(now=now))

        for line in lines:
            summary.lines_processed += 1
            match = self.matcher.match_line(line, default_time=now)
            if match is None:
                continue

            if is_whitelisted(match.ip, self.config.whitelist):
                summary.whitelisted_skipped += 1
                self.storage.log_event(
                    AuditEvent(
                        event_type="whitelist_skip",
                        ip=match.ip,
                        jail=match.jail,
                        detail=f"Ignored whitelisted IP attempt ({match.service})",
                        created_at=now,
                    )
                )
                continue

            summary.failures_matched += 1
            event_time = match.timestamp if use_log_timestamps else now
            self.storage.log_event(
                AuditEvent(
                    event_type="failure",
                    ip=match.ip,
                    jail=match.jail,
                    detail=f"user={match.username or 'unknown'} service={match.service}",
                    created_at=event_time,
                )
            )

            existing = self.storage.get_ban(match.ip)
            if existing is not None and existing.active:
                continue

            jail_cfg = self.matcher.get_jail(match.jail)
            if jail_cfg is None:
                continue

            key = (match.jail, match.ip)
            bucket = self._attempts[key]
            bucket.append(event_time)

            cutoff = event_time - timedelta(seconds=jail_cfg.find_time)
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) >= jail_cfg.max_retry:
                ban = self._apply_ban(
                    ip=match.ip,
                    jail_cfg=jail_cfg,
                    attempts=len(bucket),
                    when=event_time,
                )
                bucket.clear()
                summary.newly_banned.append(ban.ip)

        return summary

    def _apply_ban(
        self,
        ip: str,
        jail_cfg: JailConfig,
        attempts: int,
        when: datetime,
    ) -> BanRecord:
        previous = self.storage.get_ban(ip)
        offenses = (previous.offenses + 1) if previous else 1
        multiplier = jail_cfg.recidive_multiplier ** max(offenses - 1, 0)
        duration = int(jail_cfg.ban_time * multiplier)
        expires_at = when + timedelta(seconds=duration)
        commands = self.backend.ban_ip(ip, jail_cfg.name)

        record = BanRecord(
            ip=ip,
            jail=jail_cfg.name,
            reason=f"{attempts} failed attempts in {jail_cfg.find_time}s window",
            attempts=attempts,
            offenses=offenses,
            banned_at=when,
            expires_at=expires_at,
            active=True,
            unbanned_at=None,
            backend_commands=commands,
        )
        self.storage.upsert_ban(record)
        self.storage.log_event(
            AuditEvent(
                event_type="ban",
                ip=ip,
                jail=jail_cfg.name,
                detail=f"Banned for {duration}s (offense #{offenses}, attempts={attempts})",
                created_at=when,
            )
        )
        return record

    def expire_bans(self, now: datetime | None = None) -> list[str]:
        """Lift all active bans whose expiration timestamp has passed."""
        current = now or self._now()
        unbanned: list[str] = []
        for ban in self.storage.list_bans(active_only=True):
            if ban.expires_at <= current:
                self.backend.unban_ip(ban.ip, ban.jail)
                self.storage.mark_unbanned(ban.ip, when=current)
                self.storage.log_event(
                    AuditEvent(
                        event_type="expire",
                        ip=ban.ip,
                        jail=ban.jail,
                        detail="Ban TTL expired automatically",
                        created_at=current,
                    )
                )
                unbanned.append(ban.ip)
        return unbanned

    def unban_ip(self, ip: str) -> BanRecord | None:
        """Manually unban an active IP and record the audit event."""
        existing = self.storage.get_ban(ip)
        if existing is None or not existing.active:
            return None
        self.backend.unban_ip(ip, existing.jail)
        updated = self.storage.mark_unbanned(ip, when=self._now())
        self.storage.log_event(
            AuditEvent(
                event_type="unban",
                ip=ip,
                jail=existing.jail,
                detail="Manually unbanned",
                created_at=self._now(),
            )
        )
        return updated

    def scan_file(self, log_path: Path, use_log_timestamps: bool = True) -> ProcessSummary:
        """Read and evaluate an entire authentication log file once."""
        if not log_path.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        return self.ingest_lines(lines, use_log_timestamps=use_log_timestamps)

    def watch_file(
        self,
        log_path: Path,
        poll_interval: float = 1.0,
        max_cycles: int | None = None,
    ) -> ProcessSummary:
        """Tail a log file with rotation handling until max_cycles or KeyboardInterrupt."""
        total = ProcessSummary()
        offset = 0
        cycles = 0

        while max_cycles is None or cycles < max_cycles:
            cycles += 1
            if log_path.exists():
                size = log_path.stat().st_size
                if size < offset:
                    offset = 0
                with log_path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
                    offset = fh.tell()
                if chunk:
                    batch = self.ingest_lines(chunk.splitlines(), use_log_timestamps=False)
                    total.lines_processed += batch.lines_processed
                    total.failures_matched += batch.failures_matched
                    total.whitelisted_skipped += batch.whitelisted_skipped
                    total.newly_banned.extend(batch.newly_banned)
                    total.expired_unbanned.extend(batch.expired_unbanned)
            else:
                total.expired_unbanned.extend(self.expire_bans())

            if max_cycles is not None and cycles >= max_cycles:
                break
            time.sleep(poll_interval)
        return total


def generate_sample_auth_log(output_path: Path, attacker_ips: int = 3) -> Path:
    """Write a realistic synthetic auth.log mixing benign SSH logins and brute-force attacks."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    lines: list[str] = []

    for idx in range(1, attacker_ips + 1):
        ip = f"203.0.113.{10 + idx}"
        for attempt in range(7):
            ts = (now + timedelta(seconds=attempt * 4)).strftime("%b %d %H:%M:%S")
            user = random.choice(["root", "admin", "ubuntu", "postgres"])
            lines.append(
                f"{ts} prod-box sshd[{1200 + idx}]: Failed password for invalid user "
                f"{user} from {ip} port {41000 + attempt} ssh2"
            )

    # Benign normal login + whitelisted localhost typo
    ts_ok = (now + timedelta(seconds=35)).strftime("%b %d %H:%M:%S")
    lines.append(
        f"{ts_ok} prod-box sshd[1300]: Accepted publickey for deploy from 198.51.100.5 port 52211"
    )
    lines.append(
        f"{ts_ok} prod-box sshd[1301]: Failed password for dev from 127.0.0.1 port 52212 ssh2"
    )
    lines.append(
        f"{ts_ok} prod-box sshd[1302]: Failed password for dev from 127.0.0.1 port 52213 ssh2"
    )

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path
