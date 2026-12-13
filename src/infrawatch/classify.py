"""Rule-based device classification.

Every rule adds points to a role and records a human-readable reason, so the
result is explainable ("why is this a camera?") instead of a black box.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Host

# Small built-in OUI table (first three MAC octets). Extend with
# register_vendors() or the `vendors:` section of an IP plan.
OUI_VENDORS: dict[str, str] = {
    "00:40:8c": "Axis Communications",
    "ac:cc:8e": "Axis Communications",
    "00:15:5d": "Microsoft Hyper-V",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "52:54:00": "QEMU/KVM",
    "08:00:27": "VirtualBox",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
}

CAMERA_VENDORS = ("axis", "hikvision", "dahua", "bosch", "hanwha", "mobotix", "uniview")


def register_vendors(mapping: dict[str, str]) -> None:
    """Add or override OUI prefixes, e.g. {"44:19:b6": "Hikvision"}."""
    for prefix, vendor in mapping.items():
        OUI_VENDORS[prefix.lower().replace("-", ":")[:8]] = vendor


def lookup_vendor(mac: str | None) -> str | None:
    if not mac:
        return None
    return OUI_VENDORS.get(mac.lower().replace("-", ":")[:8])


def classify_host(host: Host) -> tuple[str, list[str]]:
    """Return (role, reasons) for a host based on ports, banners and vendor."""
    ports = set(host.open_ports)
    banners = " ".join(host.banners.values()).lower()
    vendor = (host.vendor or "").lower()
    score: dict[str, int] = defaultdict(int)
    reasons: dict[str, list[str]] = defaultdict(list)

    def hit(role: str, points: int, reason: str) -> None:
        score[role] += points
        reasons[role].append(reason)

    # --- cameras / video ---
    if ports & {554, 8554}:
        hit("camera", 3, "RTSP port open")
    if host.rtsp and host.rtsp.get("reachable"):
        hit("camera", 3, "answers RTSP OPTIONS")
    if any(v in vendor for v in CAMERA_VENDORS):
        hit("camera", 4, f"camera vendor ({host.vendor})")

    # --- Windows ---
    if {135, 445} <= ports:
        hit("windows", 3, "MS RPC + SMB open")
    elif 445 in ports:
        hit("windows", 1, "SMB open")
    if 3389 in ports:
        hit("windows", 3, "RDP open")
    if 5985 in ports:
        hit("windows", 2, "WinRM open")
    if "microsoft" in banners:
        hit("windows", 2, "Microsoft banner")

    # --- Linux / Unix ---
    if 22 in ports:
        ssh = host.banners.get(22, "").lower()
        if any(d in ssh for d in ("ubuntu", "debian", "raspbian", "el7", "el8", "el9")):
            hit("linux", 4, f"Linux SSH banner ({host.banners[22][:40]})")
        elif "openssh" in ssh:
            hit("linux", 2, "OpenSSH banner")
        else:
            hit("linux", 1, "SSH open")
    if "raspberry" in vendor:
        hit("linux", 2, "Raspberry Pi vendor")

    # --- printers ---
    if 9100 in ports:
        hit("printer", 4, "JetDirect port open")
    if 631 in ports:
        hit("printer", 2, "IPP open")

    # --- network gear ---
    if 23 in ports:
        hit("network-device", 2, "Telnet open")
    if 53 in ports and 22 in ports:
        hit("network-device", 2, "DNS + SSH (router/firewall)")
    if any(k in banners for k in ("cisco", "routeros", "mikrotik", "fortinet", "unifi")):
        hit("network-device", 4, "network vendor banner")

    # --- IoT ---
    if 1883 in ports:
        hit("iot", 3, "MQTT broker/client open")

    # --- hypervisor guests (weak signal, used only as tie-breaker context) ---
    if any(v in vendor for v in ("vmware", "hyper-v", "qemu", "virtualbox")):
        reasons["_vm"].append(f"virtual NIC ({host.vendor})")

    candidates = {r: s for r, s in score.items() if not r.startswith("_")}
    if not candidates:
        if ports & {80, 443, 8080, 8443}:
            return "web-device", ["only web ports open"]
        return "unknown", ["no identifying services"]

    role = max(candidates, key=lambda r: (candidates[r], r))
    return role, reasons[role] + reasons.get("_vm", [])
