"""SQLite persistence for active/expired bans, audit events, and recidive history."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from log_fail2ban_blocker.models import AuditEvent, BanRecord


class BanStorage:
    """Thread-safe SQLite store for ban state and intrusion events."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bans (
                    ip TEXT PRIMARY KEY,
                    jail TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    attempts INTEGER NOT NULL,
                    offenses INTEGER NOT NULL DEFAULT 1,
                    banned_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    unbanned_at TEXT,
                    backend_commands TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    jail TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def upsert_ban(self, record: BanRecord) -> None:
        """Insert or update a ban record."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO bans (
                    ip, jail, reason, attempts, offenses, banned_at,
                    expires_at, active, unbanned_at, backend_commands
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    jail = excluded.jail,
                    reason = excluded.reason,
                    attempts = excluded.attempts,
                    offenses = excluded.offenses,
                    banned_at = excluded.banned_at,
                    expires_at = excluded.expires_at,
                    active = excluded.active,
                    unbanned_at = excluded.unbanned_at,
                    backend_commands = excluded.backend_commands
                """,
                (
                    record.ip,
                    record.jail,
                    record.reason,
                    record.attempts,
                    record.offenses,
                    record.banned_at.isoformat(),
                    record.expires_at.isoformat(),
                    1 if record.active else 0,
                    record.unbanned_at.isoformat() if record.unbanned_at else None,
                    json.dumps(record.backend_commands),
                ),
            )

    def get_ban(self, ip: str) -> BanRecord | None:
        """Retrieve a ban record by IP address."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM bans WHERE ip = ?", (ip,)).fetchone()
        return self._row_to_ban(row) if row else None

    def list_bans(self, active_only: bool = True) -> list[BanRecord]:
        """List active or all recorded IP bans."""
        query = "SELECT * FROM bans WHERE active = 1 ORDER BY banned_at DESC"
        if not active_only:
            query = "SELECT * FROM bans ORDER BY banned_at DESC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_ban(r) for r in rows]

    def mark_unbanned(self, ip: str, when: datetime | None = None) -> BanRecord | None:
        """Mark an active IP ban as inactive."""
        ts = (when or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE bans SET active = 0, unbanned_at = ? WHERE ip = ? AND active = 1",
                (ts, ip),
            )
        return self.get_ban(ip)

    def log_event(self, event: AuditEvent) -> None:
        """Append an intrusion or enforcement event."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO events (event_type, ip, jail, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event.event_type,
                    event.ip,
                    event.jail,
                    event.detail,
                    event.created_at.isoformat(),
                ),
            )

    def list_events(self, limit: int = 50) -> list[AuditEvent]:
        """Fetch most recent audit events."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            AuditEvent(
                id=r["id"],
                event_type=r["event_type"],
                ip=r["ip"],
                jail=r["jail"],
                detail=r["detail"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_ban(row: sqlite3.Row) -> BanRecord:
        return BanRecord(
            ip=row["ip"],
            jail=row["jail"],
            reason=row["reason"],
            attempts=row["attempts"],
            offenses=row["offenses"],
            banned_at=datetime.fromisoformat(row["banned_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
            active=bool(row["active"]),
            unbanned_at=(
                datetime.fromisoformat(row["unbanned_at"]) if row["unbanned_at"] else None
            ),
            backend_commands=json.loads(row["backend_commands"]),
        )
