"""Typer + Rich CLI for monitoring auth logs and managing brute-force IP bans."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from log_fail2ban_blocker.config import GuardConfig
from log_fail2ban_blocker.services.engine import Fail2BanEngine, generate_sample_auth_log
from log_fail2ban_blocker.web import create_web_app

app = typer.Typer(
    name="fail2ban-clone",
    help="Watch authentication logs and automatically block brute-forcing IPs.",
    no_args_is_help=True,
)
console = Console()


def _build_engine(
    db_path: Path | None,
    blocklist_path: Path | None,
    max_retry: int | None,
    find_time: int | None,
    ban_time: int | None,
    dry_run: bool,
) -> Fail2BanEngine:
    cfg = GuardConfig.from_env()
    updates: dict[str, object] = {"dry_run": dry_run}
    if db_path is not None:
        updates["db_path"] = db_path
    if blocklist_path is not None:
        updates["blocklist_path"] = blocklist_path
    if max_retry is not None:
        updates["max_retry"] = max_retry
    if find_time is not None:
        updates["find_time"] = find_time
    if ban_time is not None:
        updates["ban_time"] = ban_time
    return Fail2BanEngine(config=cfg.model_copy(update=updates))


@app.command()
def scan(
    log_file: Annotated[Path, typer.Argument(help="Path to auth.log / access.log file")],
    max_retry: Annotated[int, typer.Option(help="Failures before banning")] = 5,
    find_time: Annotated[int, typer.Option(help="Sliding window seconds")] = 600,
    ban_time: Annotated[int, typer.Option(help="Ban TTL seconds")] = 3600,
    db_path: Annotated[Path | None, typer.Option()] = None,
    blocklist_path: Annotated[Path | None, typer.Option()] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run/--execute")] = True,
) -> None:
    """Scan a log file once and ban IPs exceeding the brute-force threshold."""
    engine = _build_engine(db_path, blocklist_path, max_retry, find_time, ban_time, dry_run)
    summary = engine.scan_file(log_file, use_log_timestamps=True)
    console.print(
        f"[bold green]Scanned {summary.lines_processed} lines[/bold green]: "
        f"{summary.failures_matched} failures matched, "
        f"{len(summary.newly_banned)} newly banned IPs."
    )
    if summary.newly_banned:
        console.print(f"[red]Banned:[/red] {', '.join(summary.newly_banned)}")


@app.command()
def watch(
    log_file: Annotated[Path, typer.Argument(help="Log file to tail for brute-force attacks")],
    poll_interval: Annotated[float, typer.Option(help="Polling interval in seconds")] = 1.0,
    max_cycles: Annotated[int | None, typer.Option(help="Stop after N poll cycles")] = None,
    db_path: Annotated[Path | None, typer.Option()] = None,
    blocklist_path: Annotated[Path | None, typer.Option()] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run/--execute")] = True,
) -> None:
    """Continuously tail a log file and enforce bans as brute-force bursts appear."""
    engine = _build_engine(db_path, blocklist_path, None, None, None, dry_run)
    console.print(f"Watching [cyan]{log_file}[/cyan] (dry_run={dry_run})...")
    summary = engine.watch_file(log_file, poll_interval=poll_interval, max_cycles=max_cycles)
    console.print(
        f"Stopped watching. Processed {summary.lines_processed} lines; "
        f"banned {len(summary.newly_banned)} IPs."
    )


@app.command()
def status(
    db_path: Annotated[Path | None, typer.Option()] = None,
    blocklist_path: Annotated[Path | None, typer.Option()] = None,
    all_history: Annotated[bool, typer.Option("--all", help="Include expired/unbanned")] = False,
) -> None:
    """Display active (or historical) IP bans."""
    engine = _build_engine(db_path, blocklist_path, None, None, None, True)
    engine.expire_bans()
    bans = engine.storage.list_bans(active_only=not all_history)
    table = Table(title="Fail2Ban Clone - Ban Table")
    table.add_column("IP", style="cyan")
    table.add_column("Jail", style="magenta")
    table.add_column("Attempts", justify="right")
    table.add_column("Offense #", justify="right")
    table.add_column("Active")
    table.add_column("Expires At")
    for b in bans:
        table.add_row(
            b.ip,
            b.jail,
            str(b.attempts),
            str(b.offenses),
            "yes" if b.active else "no",
            b.expires_at.isoformat(),
        )
    console.print(table)


@app.command()
def unban(
    ip: Annotated[str, typer.Argument(help="IP address to unban")],
    db_path: Annotated[Path | None, typer.Option()] = None,
    blocklist_path: Annotated[Path | None, typer.Option()] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run/--execute")] = True,
) -> None:
    """Lift an active IP ban manually."""
    engine = _build_engine(db_path, blocklist_path, None, None, None, dry_run)
    res = engine.unban_ip(ip)
    if res is None:
        console.print(f"[yellow]No active ban found for {ip}[/yellow]")
        raise typer.Exit(code=1)
    console.print(f"[green]Unbanned {ip}[/green] from jail {res.jail}.")


@app.command("generate-sample")
def generate_sample(
    output: Annotated[Path, typer.Argument(help="Destination auth.log path")] = Path(
        "data/sample_auth.log"
    ),
    attackers: Annotated[int, typer.Option(help="Number of brute-force source IPs")] = 3,
) -> None:
    """Create a realistic synthetic auth.log file for testing."""
    path = generate_sample_auth_log(output, attacker_ips=attackers)
    console.print(f"[green]Generated sample log[/green] at {path}")


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Run the FastAPI web monitor dashboard."""
    uvicorn.run(create_web_app(), host=host, port=port)
