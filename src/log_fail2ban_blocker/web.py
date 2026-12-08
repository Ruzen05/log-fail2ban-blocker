"""FastAPI JSON API and security dashboard for log-fail2ban-blocker."""

from __future__ import annotations

import html
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from log_fail2ban_blocker.config import GuardConfig
from log_fail2ban_blocker.services.engine import Fail2BanEngine


class IngestRequest(BaseModel):
    """Payload to push raw log lines directly via the API."""

    lines: list[str]
    use_log_timestamps: bool = False


def create_web_app(config: GuardConfig | None = None) -> FastAPI:
    """Create the FastAPI management dashboard for active bans and jail metrics."""
    cfg = config or GuardConfig.from_env()
    engine = Fail2BanEngine(config=cfg)
    app = FastAPI(title="Fail2Ban Clone Dashboard", version="0.1.0")
    app.state.engine = engine

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        bans = engine.storage.list_bans(active_only=True)
        events = engine.storage.list_events(limit=25)
        ban_rows = "".join(
            f"<tr><td>{html.escape(b.ip)}</td><td>{html.escape(b.jail)}</td>"
            f"<td>{b.attempts} (offense #{b.offenses})</td>"
            f"<td>{b.expires_at.isoformat()}</td></tr>"
            for b in bans
        )
        if not ban_rows:
            ban_rows = "<tr><td colspan='4'>No active IP bans</td></tr>"

        event_rows = "".join(
            f"<li><strong>[{html.escape(e.event_type)}]</strong> "
            f"{html.escape(e.ip)} ({html.escape(e.jail)}) - {html.escape(e.detail)}</li>"
            for e in events
        )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Fail2Ban Clone Monitor</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}table{width:100%;"
            "border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #334155;"
            "padding:.6rem;text-align:left}th{background:#1e293b}</style></head>"
            "<body><h1>Fail2Ban Clone Monitor</h1>"
            f"<p>Dry-run enforcement: <strong>{cfg.dry_run}</strong> | "
            f"Active bans: <strong>{len(bans)}</strong></p>"
            "<h2>Active IP Bans</h2><table><thead><tr><th>IP</th><th>Jail</th>"
            "<th>Details</th><th>Expires At</th></tr></thead>"
            f"<tbody>{ban_rows}</tbody></table>"
            f"<h2>Recent Security Events</h2><ul>{event_rows}</ul></body></html>"
        )

    @app.get("/api/bans")
    def list_bans(active_only: Annotated[bool, Query()] = True) -> dict[str, object]:
        engine.expire_bans()
        bans = engine.storage.list_bans(active_only=active_only)
        return {
            "count": len(bans),
            "blocked_in_backend": engine.backend.list_blocked_ips(),
            "bans": [b.model_dump(mode="json") for b in bans],
        }

    @app.post("/api/ingest")
    def ingest_logs(payload: IngestRequest) -> dict[str, object]:
        summary = engine.ingest_lines(
            payload.lines,
            use_log_timestamps=payload.use_log_timestamps,
        )
        return summary.model_dump(mode="json")

    @app.post("/api/bans/{ip}/unban")
    def unban(ip: str) -> dict[str, object]:
        record = engine.unban_ip(ip)
        if record is None:
            raise HTTPException(status_code=404, detail=f"No active ban found for {ip}")
        return {"status": "unbanned", "ban": record.model_dump(mode="json")}

    @app.get("/api/events")
    def get_events(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> dict[str, object]:
        events = engine.storage.list_events(limit=limit)
        return {"events": [e.model_dump(mode="json") for e in events]}

    return app
