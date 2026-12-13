"""ONVIF WS-Discovery: find IP cameras and NVRs via UDP multicast.

Sends a WS-Discovery Probe for NetworkVideoTransmitter devices to
239.255.255.250:3702 and collects the ProbeMatch answers. Works only inside the
local broadcast domain (multicast is normally not routed between VLANs).
"""

from __future__ import annotations

import ipaddress
import socket
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote, urlparse

MULTICAST_ADDR = ("239.255.255.250", 3702)

PROBE_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <w:MessageID>uuid:{message_id}</w:MessageID>
    <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
  </e:Body>
</e:Envelope>"""


@dataclass
class OnvifDevice:
    ip: str
    xaddrs: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    endpoint: str | None = None

    @property
    def name(self) -> str | None:
        return self._scope_value("name")

    @property
    def hardware(self) -> str | None:
        return self._scope_value("hardware")

    def _scope_value(self, key: str) -> str | None:
        prefix = f"onvif://www.onvif.org/{key}/"
        for scope in self.scopes:
            if scope.lower().startswith(prefix):
                return unquote(scope[len(prefix) :])
        return None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.update(name=self.name, hardware=self.hardware)
        return data


def build_probe(message_id: str | None = None) -> bytes:
    return PROBE_TEMPLATE.format(message_id=message_id or uuid.uuid4()).encode()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_probe_match(payload: bytes, sender_ip: str) -> OnvifDevice | None:
    """Parse a ProbeMatches SOAP message. Returns None for anything else."""
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    match = next((el for el in root.iter() if _local(el.tag) == "ProbeMatch"), None)
    if match is None:
        return None
    device = OnvifDevice(ip=sender_ip)
    for el in match.iter():
        name, text = _local(el.tag), (el.text or "").strip()
        if name == "XAddrs":
            device.xaddrs = text.split()
        elif name == "Scopes":
            device.scopes = text.split()
        elif name == "Address" and text:
            device.endpoint = text
    # Prefer the IP from the service URL (the device may answer from another interface)
    for xaddr in device.xaddrs:
        host = urlparse(xaddr).hostname
        if host:
            device.ip = host
            break
    return device


def discover(timeout: float = 3.0, interface_ip: str | None = None) -> list[OnvifDevice]:
    """Send a probe and collect answers for `timeout` seconds."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    if interface_ip:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface_ip))
    sock.settimeout(0.3)
    devices: dict[str, OnvifDevice] = {}
    try:
        sock.sendto(build_probe(), MULTICAST_ADDR)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                payload, (addr, _) = sock.recvfrom(65535)
            except TimeoutError:
                continue
            device = parse_probe_match(payload, addr)
            if device:
                devices[device.endpoint or device.ip] = device
    finally:
        sock.close()
    return sorted(devices.values(), key=_ip_sort_key)


def _ip_sort_key(device: OnvifDevice) -> tuple[int, str]:
    try:
        return int(ipaddress.ip_address(device.ip)), ""
    except ValueError:  # hostname instead of an address
        return 2**128, device.ip
