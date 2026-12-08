"""Runtime configuration and CIDR whitelist utilities."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class GuardConfig(BaseModel):
    """Global settings for the fail2ban clone engine."""

    db_path: Path = Field(default_factory=lambda: Path("data/fail2ban.db"))
    blocklist_path: Path = Field(default_factory=lambda: Path("data/blocked_ips.json"))
    max_retry: int = Field(default=5, ge=1)
    find_time: int = Field(default=600, ge=1)
    ban_time: int = Field(default=3600, ge=1)
    dry_run: bool = True
    firewall_backend: str = "dryrun"
    whitelist: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])

    @classmethod
    def from_env(cls) -> GuardConfig:
        """Build configuration from environment variables with safe defaults."""
        wl_raw = os.getenv("F2B_WHITELIST", "127.0.0.1,::1")
        wl = [item.strip() for item in wl_raw.split(",") if item.strip()]
        return cls(
            db_path=Path(os.getenv("F2B_DB_PATH", "data/fail2ban.db")),
            blocklist_path=Path(os.getenv("F2B_BLOCKLIST_PATH", "data/blocked_ips.json")),
            max_retry=int(os.getenv("F2B_MAX_RETRY", "5")),
            find_time=int(os.getenv("F2B_FIND_TIME", "600")),
            ban_time=int(os.getenv("F2B_BAN_TIME", "3600")),
            dry_run=os.getenv("F2B_DRY_RUN", "true").strip().lower() not in {"0", "false", "no"},
            whitelist=wl,
        )


def is_whitelisted(ip_str: str, whitelist: list[str]) -> bool:
    """Return True if an IP falls within any IP or CIDR entry in whitelist."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    for entry in whitelist:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False
