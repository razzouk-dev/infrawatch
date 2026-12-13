"""RTSP probing for IP cameras and video recorders (RFC 2326).

Sends OPTIONS and DESCRIBE without credentials to find out
  * whether the RTSP service answers,
  * which server software it reports,
  * whether streams are reachable without authentication (critical),
  * whether only HTTP Basic auth is offered (cleartext password - warning).
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import Finding, Severity

USER_AGENT = "infrawatch/0.1"


@dataclass
class RtspResponse:
    status: int
    reason: str
    headers: dict[str, str]


@dataclass
class RtspResult:
    ip: str
    port: int
    reachable: bool = False
    server: str | None = None
    methods: list[str] = field(default_factory=list)
    describe_status: int | None = None
    auth: str = "unknown"  # none | basic | digest | basic+digest | unknown
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_response(raw: bytes) -> RtspResponse:
    """Parse the status line and headers of an RTSP response."""
    text = raw.decode("utf-8", errors="replace")
    head = text.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("RTSP/"):
        raise ValueError(f"Not an RTSP response: {lines[0][:60]!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            # multiple WWW-Authenticate headers are common -> join them
            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    return RtspResponse(int(parts[1]), parts[2] if len(parts) > 2 else "", headers)


def auth_scheme(header: str | None) -> str:
    if not header:
        return "unknown"
    h = header.lower()
    basic, digest = "basic" in h, "digest" in h
    if basic and digest:
        return "basic+digest"
    if digest:
        return "digest"
    if basic:
        return "basic"
    return "unknown"


async def _request(ip: str, port: int, method: str, url: str, cseq: int, timeout: float) -> RtspResponse:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    try:
        extra = "Accept: application/sdp\r\n" if method == "DESCRIBE" else ""
        request = f"{method} {url} RTSP/1.0\r\nCSeq: {cseq}\r\nUser-Agent: {USER_AGENT}\r\n{extra}\r\n"
        writer.write(request.encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        return parse_response(raw)
    finally:
        writer.close()
        with contextlib.suppress(asyncio.TimeoutError, OSError):
            await asyncio.wait_for(writer.wait_closed(), 0.5)


async def probe_rtsp(ip: str, port: int = 554, path: str = "/", timeout: float = 3.0) -> RtspResult:
    """Run OPTIONS + DESCRIBE against a device. Never raises."""
    result = RtspResult(ip=ip, port=port)
    url = f"rtsp://{ip}:{port}{path}"
    try:
        options = await _request(ip, port, "OPTIONS", url, 1, timeout)
        result.reachable = True
        result.server = options.headers.get("server")
        result.methods = [m.strip() for m in options.headers.get("public", "").split(",") if m.strip()]
        describe = await _request(ip, port, "DESCRIBE", url, 2, timeout)
        result.describe_status = describe.status
        if describe.status == 200:
            result.auth = "none"
        elif describe.status == 401:
            result.auth = auth_scheme(describe.headers.get("www-authenticate"))
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError, ValueError) as exc:
        result.error = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    return result


def evaluate_rtsp(result: RtspResult | dict[str, Any]) -> list[Finding]:
    """Turn an RTSP probe result into security findings."""
    r = result if isinstance(result, dict) else result.to_dict()
    target = f"{r['ip']}:{r['port']}"
    findings: list[Finding] = []
    if not r.get("reachable"):
        return findings
    if r.get("auth") == "none":
        findings.append(Finding(Severity.CRITICAL, "camera", target, "RTSP stream accessible without login"))
    elif r.get("auth") == "basic":
        findings.append(
            Finding(
                Severity.WARNING,
                "camera",
                target,
                "RTSP offers only Basic auth (password sent base64-encoded, effectively cleartext)",
            )
        )
    if r.get("server"):
        findings.append(Finding(Severity.INFO, "camera", target, f"RTSP server: {r['server']}"))
    return findings
