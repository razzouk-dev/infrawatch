"""IP address management: a YAML IP plan as the single source of truth.

* validate_plan()  - consistency checks of the plan itself
* utilization()    - how full each network is
* audit()          - compare the plan with a real network scan
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import Finding, Host, Severity

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass
class Reservation:
    ip: IPAddr
    name: str
    mac: str | None = None
    role: str | None = None


@dataclass
class Network:
    name: str
    cidr: IPNet
    vlan: int | None = None
    gateway: IPAddr | None = None
    dhcp: tuple[IPAddr, IPAddr] | None = None
    expected_roles: list[str] = field(default_factory=list)
    reservations: list[Reservation] = field(default_factory=list)

    def in_dhcp(self, ip: IPAddr) -> bool:
        return self.dhcp is not None and self.dhcp[0] <= ip <= self.dhcp[1]

    @property
    def usable(self) -> int:
        n = self.cidr.num_addresses
        return n - 2 if self.cidr.version == 4 and self.cidr.prefixlen < 31 else n


@dataclass
class IPPlan:
    site: str
    networks: list[Network]
    vendors: dict[str, str] = field(default_factory=dict)

    def network_for(self, ip: str | IPAddr) -> Network | None:
        addr = ipaddress.ip_address(ip)
        candidates = [n for n in self.networks if addr in n.cidr]
        # most specific network wins
        return max(candidates, key=lambda n: n.cidr.prefixlen, default=None)

    def reservation_for(self, ip: str | IPAddr) -> Reservation | None:
        addr = ipaddress.ip_address(ip)
        for net in self.networks:
            for res in net.reservations:
                if res.ip == addr:
                    return res
        return None


class PlanError(ValueError):
    """Raised for syntactically invalid plans (bad CIDR, missing keys, ...)."""


def _parse_range(spec: str, where: str) -> tuple[IPAddr, IPAddr]:
    try:
        start_s, end_s = (s.strip() for s in spec.split("-", 1))
        start, end = ipaddress.ip_address(start_s), ipaddress.ip_address(end_s)
    except ValueError as exc:
        raise PlanError(f"{where}: invalid DHCP range {spec!r}") from exc
    if end < start:
        raise PlanError(f"{where}: DHCP range end is before start")
    return start, end


def parse_plan(data: dict[str, Any]) -> IPPlan:
    if not isinstance(data, dict) or "networks" not in data:
        raise PlanError("plan must be a mapping with a 'networks' list")
    networks: list[Network] = []
    for i, raw in enumerate(data["networks"]):
        where = f"networks[{i}] ({raw.get('name', '?')})"
        try:
            net = Network(
                name=str(raw["name"]),
                cidr=ipaddress.ip_network(raw["cidr"], strict=True),
                vlan=int(raw["vlan"]) if raw.get("vlan") is not None else None,
                gateway=ipaddress.ip_address(raw["gateway"]) if raw.get("gateway") else None,
                dhcp=_parse_range(raw["dhcp"], where) if raw.get("dhcp") else None,
                expected_roles=list(raw.get("expected_roles", [])),
            )
            for res in raw.get("reservations", []) or []:
                net.reservations.append(
                    Reservation(
                        ip=ipaddress.ip_address(res["ip"]),
                        name=str(res["name"]),
                        mac=str(res["mac"]).lower().replace("-", ":") if res.get("mac") else None,
                        role=res.get("role"),
                    )
                )
        except KeyError as exc:
            raise PlanError(f"{where}: missing key {exc}") from exc
        except ValueError as exc:
            if isinstance(exc, PlanError):
                raise
            raise PlanError(f"{where}: {exc}") from exc
        networks.append(net)
    return IPPlan(
        site=str(data.get("site", "unnamed site")),
        networks=networks,
        vendors={str(k): str(v) for k, v in (data.get("vendors") or {}).items()},
    )


def load_plan(path: str | Path) -> IPPlan:
    with open(path, encoding="utf-8") as fh:
        return parse_plan(yaml.safe_load(fh))


def validate_plan(plan: IPPlan) -> list[Finding]:
    """Check the plan for overlaps, duplicates and out-of-range entries."""
    findings: list[Finding] = []

    def add(sev: Severity, target: str, msg: str) -> None:
        findings.append(Finding(sev, "ipam", target, msg))

    nets = plan.networks
    for i, a in enumerate(nets):
        for b in nets[i + 1 :]:
            if a.cidr.version == b.cidr.version and a.cidr.overlaps(b.cidr):
                add(Severity.CRITICAL, a.name, f"{a.cidr} overlaps {b.name} ({b.cidr})")

    vlans: dict[int, str] = {}
    for net in nets:
        if net.vlan is not None:
            if not 1 <= net.vlan <= 4094:
                add(Severity.CRITICAL, net.name, f"VLAN ID {net.vlan} outside 1-4094")
            if net.vlan in vlans:
                add(Severity.WARNING, net.name, f"VLAN {net.vlan} also used by {vlans[net.vlan]}")
            vlans[net.vlan] = net.name

        hosts_range = (net.cidr.network_address, net.cidr.broadcast_address)
        if net.gateway is not None:
            if net.gateway not in net.cidr:
                add(Severity.CRITICAL, net.name, f"gateway {net.gateway} not in {net.cidr}")
            elif net.gateway in hosts_range and net.cidr.prefixlen < 31:
                add(Severity.CRITICAL, net.name, f"gateway {net.gateway} is network/broadcast")
            elif net.in_dhcp(net.gateway):
                add(Severity.CRITICAL, net.name, f"gateway {net.gateway} inside DHCP pool")

        if net.dhcp:
            start, end = net.dhcp
            if start not in net.cidr or end not in net.cidr:
                add(Severity.CRITICAL, net.name, f"DHCP range {start}-{end} outside {net.cidr}")
            elif start in hosts_range or end in hosts_range:
                add(Severity.CRITICAL, net.name, "DHCP range includes network/broadcast address")

        for res in net.reservations:
            if res.ip not in net.cidr:
                add(Severity.CRITICAL, res.name, f"{res.ip} not inside {net.name} ({net.cidr})")
            elif net.in_dhcp(res.ip):
                add(
                    Severity.WARNING,
                    res.name,
                    f"{res.ip} inside DHCP pool - risk of address conflict",
                )
            if net.gateway is not None and res.ip == net.gateway and res.role != "gateway":
                add(Severity.WARNING, res.name, f"{res.ip} is the gateway address of {net.name}")

    seen_ip: dict[IPAddr, str] = {}
    seen_mac: dict[str, str] = {}
    for net in nets:
        for res in net.reservations:
            if res.ip in seen_ip:
                add(Severity.CRITICAL, res.name, f"{res.ip} already reserved for {seen_ip[res.ip]}")
            seen_ip[res.ip] = res.name
            if res.mac:
                if res.mac in seen_mac:
                    add(Severity.WARNING, res.name, f"MAC {res.mac} also used by {seen_mac[res.mac]}")
                seen_mac[res.mac] = res.name
    return findings


@dataclass
class Utilization:
    network: str
    cidr: str
    usable: int
    reserved: int
    dhcp_pool: int
    discovered: int

    @property
    def percent(self) -> float:
        return round(100 * (self.reserved + self.dhcp_pool) / self.usable, 1) if self.usable else 0.0


def utilization(plan: IPPlan, hosts: list[Host] | None = None) -> list[Utilization]:
    result = []
    for net in plan.networks:
        pool = int(net.dhcp[1]) - int(net.dhcp[0]) + 1 if net.dhcp else 0
        found = sum(1 for h in hosts or [] if plan.network_for(h.ip) is net)
        result.append(Utilization(net.name, str(net.cidr), net.usable, len(net.reservations), pool, found))
    return result


def audit(plan: IPPlan, hosts: list[Host], scanned: list[str] | None = None) -> list[Finding]:
    """Compare the documented plan with what is really on the wire.

    `scanned` lists the CIDRs that were scanned; reservations outside them are
    not reported as offline.
    """
    findings: list[Finding] = []
    scanned_nets = [ipaddress.ip_network(s, strict=False) for s in scanned or []]
    found = {h.ip: h for h in hosts}

    def add(sev: Severity, target: str, msg: str) -> None:
        findings.append(Finding(sev, "ipam", target, msg))

    for host in hosts:
        label = f"{host.ip}" + (f" ({host.hostname})" if host.hostname else "")
        net = plan.network_for(host.ip)
        if net is None:
            add(Severity.CRITICAL, label, "address belongs to no documented network")
            continue
        res = plan.reservation_for(host.ip)
        if res is None and not net.in_dhcp(ipaddress.ip_address(host.ip)):
            add(
                Severity.WARNING,
                label,
                f"undocumented static address in {net.name} (role: {host.role})",
            )
        if res and res.mac and host.mac and res.mac != host.mac:
            add(
                Severity.CRITICAL,
                label,
                f"MAC {host.mac} does not match documented {res.mac} ({res.name}) "
                "- device swapped or IP conflict",
            )
        if net.expected_roles and host.role not in ("unknown", *net.expected_roles):
            if host.role == "camera":
                # cameras belong in an isolated video VLAN - treat as segmentation breach
                add(Severity.CRITICAL, label, f"camera outside video VLAN (found in {net.name})")
            else:
                add(
                    Severity.WARNING,
                    label,
                    f"{host.role} found in {net.name}, expected only {', '.join(net.expected_roles)}",
                )

    for net in plan.networks:
        for res in net.reservations:
            ip = str(res.ip)
            in_scope = not scanned_nets or any(res.ip in s for s in scanned_nets)
            if in_scope and ip not in found:
                add(Severity.WARNING, f"{ip} ({res.name})", "documented device not reachable")
    return findings
