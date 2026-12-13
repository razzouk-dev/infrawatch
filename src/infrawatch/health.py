"""Evaluate health reports produced by the Linux and Windows agents.

Agents (agents/linux/infrawatch-agent.sh, agents/windows/Get-InfrawatchHealth.ps1)
write one JSON file per host into a shared directory. This module loads those
files and applies thresholds. Schema (all fields except hostname optional):

{
  "hostname": "srv-file01", "os": "windows", "os_version": "...",
  "collected_at": "2026-12-13T07:00:00Z", "uptime_seconds": 86400,
  "cpu_load_percent": 12.5,
  "memory": {"total_mb": 16384, "used_percent": 61.2},
  "disks": [{"mount": "C:", "total_gb": 237.9, "used_percent": 71.4}],
  "services": [{"name": "Spooler", "state": "running"}],
  "pending_updates": 3, "reboot_required": false,
  "failed_logins_24h": 0, "errors_24h": 2
}
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .models import Finding, Severity


@dataclass
class Thresholds:
    disk_warning: float = 80.0
    disk_critical: float = 90.0
    memory_warning: float = 90.0
    memory_critical: float = 97.0
    cpu_warning: float = 90.0
    updates_warning: int = 1
    updates_critical: int = 30
    failed_logins_warning: int = 20
    failed_logins_critical: int = 200
    errors_warning: int = 50
    uptime_warning_days: int = 60
    stale_hours: float = 26.0

    @classmethod
    def load(cls, path: str | Path | None) -> Thresholds:
        if not path:
            return cls()
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown threshold keys: {', '.join(sorted(unknown))}")
        return cls(**data)


def load_reports(paths: list[str | Path]) -> list[dict[str, Any]]:
    """Load agent JSON files. Directories are scanned for *.json (non-recursive)."""
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.glob("*.json")) if p.is_dir() else [p])
    reports = []
    for f in files:
        # PowerShell 5.1 writes UTF-8 with BOM -> utf-8-sig handles both
        data = json.loads(f.read_text(encoding="utf-8-sig"))
        data.setdefault("_file", str(f))
        reports.append(data)
    return reports


def _parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate_report(
    report: dict[str, Any], t: Thresholds | None = None, now: datetime | None = None
) -> list[Finding]:
    t = t or Thresholds()
    now = now or datetime.now(timezone.utc)
    host = report.get("hostname") or report.get("_file", "?")
    out: list[Finding] = []

    def add(sev: Severity, msg: str) -> None:
        out.append(Finding(sev, "health", host, msg))

    if ts := report.get("collected_at"):
        try:
            age_h = (now - _parse_time(ts)).total_seconds() / 3600
            if age_h > t.stale_hours:
                add(Severity.CRITICAL, f"report is {age_h:.0f}h old - agent not running?")
        except ValueError:
            add(Severity.WARNING, f"invalid timestamp {ts!r}")
    else:
        add(Severity.WARNING, "report has no timestamp")

    for disk in report.get("disks", []):
        used = float(disk.get("used_percent", 0))
        name = disk.get("mount", "?")
        if used >= t.disk_critical:
            add(Severity.CRITICAL, f"disk {name} {used:.0f}% full")
        elif used >= t.disk_warning:
            add(Severity.WARNING, f"disk {name} {used:.0f}% full")

    mem = report.get("memory") or {}
    if (used := mem.get("used_percent")) is not None:
        if used >= t.memory_critical:
            add(Severity.CRITICAL, f"memory {used:.0f}% used")
        elif used >= t.memory_warning:
            add(Severity.WARNING, f"memory {used:.0f}% used")

    if (cpu := report.get("cpu_load_percent")) is not None and cpu >= t.cpu_warning:
        add(Severity.WARNING, f"CPU load {cpu:.0f}%")

    for svc in report.get("services", []):
        state = str(svc.get("state", "unknown")).lower()
        if state not in ("running", "active"):
            add(Severity.CRITICAL, f"service {svc.get('name')} is {state}")

    updates = report.get("pending_updates")
    if isinstance(updates, int) and updates >= 0:
        if updates >= t.updates_critical:
            add(Severity.CRITICAL, f"{updates} pending updates")
        elif updates >= t.updates_warning:
            add(Severity.WARNING, f"{updates} pending updates")

    if report.get("reboot_required"):
        add(Severity.WARNING, "reboot required")

    fails = report.get("failed_logins_24h")
    if isinstance(fails, int):
        if fails >= t.failed_logins_critical:
            add(Severity.CRITICAL, f"{fails} failed logins in 24h - brute force?")
        elif fails >= t.failed_logins_warning:
            add(Severity.WARNING, f"{fails} failed logins in 24h")

    errors = report.get("errors_24h")
    if isinstance(errors, int) and errors >= t.errors_warning:
        add(Severity.WARNING, f"{errors} error log entries in 24h")

    uptime = report.get("uptime_seconds")
    if isinstance(uptime, (int, float)) and uptime > t.uptime_warning_days * 86400:
        add(Severity.INFO, f"uptime {uptime / 86400:.0f} days - kernel/OS patches applied?")

    return out


def evaluate_all(
    reports: list[dict[str, Any]], t: Thresholds | None = None, now: datetime | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    for r in reports:
        findings.extend(evaluate_report(r, t, now))
    return findings
