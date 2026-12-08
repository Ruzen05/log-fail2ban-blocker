"""Firewall enforcement backends (safe JSON blocklist & command builders)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Protocol


class FirewallBackend(Protocol):
    """Protocol implemented by all IP blocking backends."""

    def ban_ip(self, ip: str, jail: str) -> list[str]:
        """Enforce a ban for `ip` and return commands/actions applied."""

    def unban_ip(self, ip: str, jail: str) -> list[str]:
        """Lift a ban for `ip` and return commands/actions applied."""

    def list_blocked_ips(self) -> list[str]:
        """Return currently blocked IP addresses recorded by the backend."""


def build_iptables_commands(ip: str, action: str = "ban") -> list[str]:
    """Build standard iptables/ip6tables commands for banning or unbanning an IP."""
    tool = "ip6tables" if ":" in ip else "iptables"
    flag = "-A" if action == "ban" else "-D"
    return [f"{tool} {flag} INPUT -s {ip} -j DROP"]


def build_nftables_commands(ip: str, action: str = "ban") -> list[str]:
    """Build nftables set element commands for banning or unbanning an IP."""
    verb = "add" if action == "ban" else "delete"
    family = "ip6" if ":" in ip else "ip"
    return [f"nft {verb} element inet filter f2b_{family} {{ {ip} }}"]


class DryRunBlocklistBackend:
    """Persists active bans in a local JSON blocklist file without touching OS firewall rules."""

    def __init__(self, blocklist_path: Path, style: str = "iptables") -> None:
        self.blocklist_path = blocklist_path
        self.style = style
        self.blocklist_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.blocklist_path.exists():
            self._write({})

    def _read(self) -> dict[str, dict[str, str]]:
        try:
            data = json.loads(self.blocklist_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _write(self, data: dict[str, dict[str, str]]) -> None:
        self.blocklist_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _preview_commands(self, ip: str, action: str) -> list[str]:
        if self.style == "nftables":
            return build_nftables_commands(ip, action=action)
        return build_iptables_commands(ip, action=action)

    def ban_ip(self, ip: str, jail: str) -> list[str]:
        data = self._read()
        cmds = self._preview_commands(ip, "ban")
        data[ip] = {"jail": jail, "command": cmds[0]}
        self._write(data)
        return cmds

    def unban_ip(self, ip: str, jail: str) -> list[str]:
        data = self._read()
        data.pop(ip, None)
        self._write(data)
        return self._preview_commands(ip, "unban")

    def list_blocked_ips(self) -> list[str]:
        return sorted(self._read().keys())


class SubprocessFirewallBackend:
    """Executes real firewall commands only when explicitly enabled (dry_run=False)."""

    def __init__(self, backend: str = "iptables") -> None:
        self.backend = backend

    def _commands(self, ip: str, action: str) -> list[str]:
        if self.backend == "nftables":
            return build_nftables_commands(ip, action=action)
        return build_iptables_commands(ip, action=action)

    def ban_ip(self, ip: str, jail: str) -> list[str]:
        cmds = self._commands(ip, "ban")
        for cmd in cmds:
            subprocess.run(cmd.split(), check=False, capture_output=True)
        return cmds

    def unban_ip(self, ip: str, jail: str) -> list[str]:
        cmds = self._commands(ip, "unban")
        for cmd in cmds:
            subprocess.run(cmd.split(), check=False, capture_output=True)
        return cmds

    def list_blocked_ips(self) -> list[str]:
        return []
