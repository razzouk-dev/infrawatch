"""Asynchronous TCP-connect network scanner.

No raw sockets and no root privileges are required: a host counts as alive when
any probed port either accepts the connection or actively refuses it (RST).
MAC addresses are read from the local ARP/neighbour table after the sweep, so
they are only available for hosts in the scanner's own layer-2 segment.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import platform
import re
import socket
import subprocess
from collections.abc import Iterable
from pathlib import Path

from .classify import classify_host, lookup_vendor
from .models import Host

# Ports chosen for the devices typically found in office, server and video surveillance networks.
DEFAULT_PORTS: list[int] = [
    21,  # FTP (cameras, NAS)
    22,  # SSH
    23,  # Telnet (old switches, cameras)
    53,  # DNS
    80,  # HTTP
    135,  # MS RPC
    139,  # NetBIOS
    443,  # HTTPS
    445,  # SMB
    554,  # RTSP
    631,  # IPP (printers)
    1883,  # MQTT (IoT)
    3389,  # RDP
    5985,  # WinRM
    8000,  # HTTP alt (Hikvision SDK, misc)
    8080,  # HTTP alt
    8443,  # HTTPS alt
    8554,  # RTSP alt
    9100,  # JetDirect (printers)
]

MAX_HOSTS = 4096

# Windows retries a SYN that was answered with RST for about 2 seconds before it
# reports "connection refused". With a shorter timeout, hosts whose probed ports
# are all closed would be missed, so Windows gets a longer default.
DEFAULT_TIMEOUT = 2.5 if platform.system() == "Windows" else 1.0


class PortState:
    OPEN = "open"
    CLOSED = "closed"  # RST received -> host is alive
    FILTERED = "filtered"  # timeout / unreachable


async def probe_port(
    ip: str, port: int, timeout: float = 1.0, grab_banner: bool = True
) -> tuple[str, str | None]:
    """Try a TCP connect. Returns (state, banner)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except ConnectionRefusedError:
        return PortState.CLOSED, None
    except (asyncio.TimeoutError, OSError):
        return PortState.FILTERED, None

    banner: str | None = None
    if grab_banner:
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=min(0.5, timeout))
            text = data.decode("utf-8", errors="replace").strip()
            banner = text.splitlines()[0][:200] if text else None
        except (asyncio.TimeoutError, OSError):
            banner = None
    writer.close()
    with contextlib.suppress(asyncio.TimeoutError, OSError):
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    return PortState.OPEN, banner


async def _reverse_dns(ip: str, timeout: float) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        name, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=timeout
        )
        return name
    except (asyncio.TimeoutError, OSError):
        return None


async def scan_host(
    ip: str,
    ports: Iterable[int],
    timeout: float,
    semaphore: asyncio.Semaphore,
    resolve: bool = True,
) -> Host | None:
    """Probe all ports of one host. Returns None if the host looks down."""

    async def guarded(port: int) -> tuple[int, str, str | None]:
        async with semaphore:
            state, banner = await probe_port(ip, port, timeout)
            return port, state, banner

    results = await asyncio.gather(*(guarded(p) for p in ports))
    alive = any(state != PortState.FILTERED for _, state, _ in results)
    if not alive:
        return None

    host = Host(ip=ip)
    for port, state, banner in sorted(results):
        if state == PortState.OPEN:
            host.open_ports.append(port)
            if banner:
                host.banners[port] = banner
    if resolve:
        host.hostname = await _reverse_dns(ip, timeout=2.0)
    return host


def expand_targets(target: str) -> list[str]:
    """Expand a CIDR, a single IP or a range like 10.0.0.10-10.0.0.50."""
    if "-" in target:
        start_s, end_s = (part.strip() for part in target.split("-", 1))
        start, end = ipaddress.ip_address(start_s), ipaddress.ip_address(end_s)
        if end < start:
            raise ValueError(f"Invalid range: {target}")
        count = int(end) - int(start) + 1
        if count > MAX_HOSTS:
            raise ValueError(f"Range too large ({count} hosts, max {MAX_HOSTS})")
        return [str(ipaddress.ip_address(int(start) + i)) for i in range(count)]

    network = ipaddress.ip_network(target, strict=False)
    if network.num_addresses > MAX_HOSTS + 2:
        raise ValueError(f"Network too large ({network.num_addresses} addresses, max {MAX_HOSTS})")
    if network.num_addresses == 1:
        return [str(network.network_address)]
    return [str(h) for h in network.hosts()]


_MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


def normalize_mac(mac: str) -> str:
    return mac.replace("-", ":").lower()


def parse_proc_net_arp(text: str) -> dict[str, str]:
    """Parse Linux /proc/net/arp."""
    table: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 4 and _MAC_RE.fullmatch(cols[3]) and cols[3] != "00:00:00:00:00:00":
            table[cols[0]] = normalize_mac(cols[3])
    return table


def parse_arp_a(text: str) -> dict[str, str]:
    """Parse the output of `arp -a` (Windows and BSD/macOS formats)."""
    table: dict[str, str] = {}
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    for line in text.splitlines():
        ip_m, mac_m = ip_re.search(line), _MAC_RE.search(line)
        if ip_m and mac_m:
            mac = normalize_mac(mac_m.group(0))
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                table[ip_m.group(1)] = mac
    return table


def read_arp_table() -> dict[str, str]:
    """Return the OS neighbour table as {ip: mac}. Never raises."""
    proc = Path("/proc/net/arp")
    try:
        if proc.exists():
            return parse_proc_net_arp(proc.read_text())
        flags = {"creationflags": 0x08000000} if platform.system() == "Windows" else {}
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10, check=False, **flags)
        return parse_arp_a(out.stdout)
    except (OSError, subprocess.SubprocessError):
        return {}


async def scan_network(
    target: str,
    ports: Iterable[int] | None = None,
    timeout: float = 1.0,
    concurrency: int = 512,
    resolve: bool = True,
) -> list[Host]:
    """Scan a CIDR / range, then enrich hosts with MAC, vendor and role."""
    port_list = sorted(set(ports or DEFAULT_PORTS))
    semaphore = asyncio.Semaphore(concurrency)
    ips = expand_targets(target)
    hosts = [
        h
        for h in await asyncio.gather(*(scan_host(ip, port_list, timeout, semaphore, resolve) for ip in ips))
        if h is not None
    ]

    arp = read_arp_table()
    for host in hosts:
        host.mac = arp.get(host.ip)
        host.vendor = lookup_vendor(host.mac)
        host.role, host.role_reasons = classify_host(host)
    hosts.sort(key=lambda h: ipaddress.ip_address(h.ip))
    return hosts


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8010' into a list of ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError(f"Invalid port specification: {spec}")
    return sorted(ports)
