"""Pydantic domain models for jails, log failures, ban records, and firewall events."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field


class JailConfig(BaseModel):
    """Configuration for a single Fail2ban jail rule set."""

    name: str
    service: str = "sshd"
    patterns: list[str]
    max_retry: int = Field(default=5, ge=1)
    find_time: int = Field(default=600, ge=1, description="Sliding window in seconds")
    ban_time: int = Field(default=3600, ge=1, description="Initial ban duration in seconds")
    recidive_multiplier: float = Field(default=2.0, ge=1.0)
    enabled: bool = True


class FailureMatch(BaseModel):
    """A matched authentication failure extracted from a log line."""

    ip: str
    jail: str
    service: str
    username: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_line: str = ""


class BanRecord(BaseModel):
    """Active or historical IP ban state."""

    ip: str
    jail: str
    reason: str
    attempts: int
    offenses: int = 1
    banned_at: datetime
    expires_at: datetime
    active: bool = True
    unbanned_at: datetime | None = None
    backend_commands: list[str] = Field(default_factory=list)


class AuditEvent(BaseModel):
    """Persistent event logged to SQLite."""

    id: int | None = None
    event_type: Literal["failure", "ban", "unban", "expire", "whitelist_skip"]
    ip: str
    jail: str
    detail: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ProcessSummary(BaseModel):
    """Summary returned after ingesting a batch or file of log lines."""

    lines_processed: int = 0
    failures_matched: int = 0
    whitelisted_skipped: int = 0
    newly_banned: list[str] = Field(default_factory=list)
    expired_unbanned: list[str] = Field(default_factory=list)
