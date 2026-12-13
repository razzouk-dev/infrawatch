"""Shared data models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Severity of a finding. The integer value doubles as a monitoring exit code."""

    OK = 0
    INFO = 0
    WARNING = 1
    CRITICAL = 2

    @property
    def label(self) -> str:
        return {0: "info", 1: "warning", 2: "critical"}[int(self)]

    @classmethod
    def parse(cls, value: str | int) -> Severity:
        if isinstance(value, int):
            return cls(value)
        return {"info": cls.INFO, "warning": cls.WARNING, "critical": cls.CRITICAL}[value.lower()]


@dataclass
class Finding:
    """A single problem or observation produced by one of the checks."""

    severity: Severity
    source: str  # which module produced it: ipam, health, camera, ...
    target: str  # host, network or object the finding is about
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity.label,
            "source": self.source,
            "target": self.target,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            severity=Severity.parse(data["severity"]),
            source=data["source"],
            target=data["target"],
            message=data["message"],
        )


@dataclass
class Host:
    """A device discovered on the network."""

    ip: str
    alive: bool = True
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    open_ports: list[int] = field(default_factory=list)
    banners: dict[int, str] = field(default_factory=dict)
    role: str = "unknown"
    role_reasons: list[str] = field(default_factory=list)
    rtsp: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["banners"] = {str(k): v for k, v in self.banners.items()}
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Host:
        data = dict(data)
        data["banners"] = {int(k): v for k, v in data.get("banners", {}).items()}
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


def worst_severity(findings: list[Finding]) -> Severity:
    """Return the highest severity in a list of findings (OK if empty)."""
    return max((f.severity for f in findings), default=Severity.OK)
