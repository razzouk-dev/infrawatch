"""Generate a realistic demo data set (scan + agent reports) with fresh timestamps.

    python examples/generate_demo.py            # writes examples/demo/
    infrawatch report --plan examples/ipplan.yaml --scan examples/demo/scan.json \
        --health examples/demo/health -o report.html

The data contains deliberate problems so every check has something to show:
swapped camera, camera in the server VLAN, unauthenticated RTSP stream,
full disk, SSH brute force, stale agent, undocumented static IP ...
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).parent / "demo"
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def host(ip, name, mac, vendor, role, ports, reasons, banners=None, rtsp=None):
    return {
        "ip": ip,
        "alive": True,
        "hostname": name,
        "mac": mac,
        "vendor": vendor,
        "open_ports": ports,
        "banners": banners or {},
        "role": role,
        "role_reasons": reasons,
        "rtsp": rtsp,
    }


def rtsp(ip, auth, server):
    return {
        "ip": ip,
        "port": 554,
        "reachable": True,
        "server": server,
        "methods": ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"],
        "describe_status": 200 if auth == "none" else 401,
        "auth": auth,
        "error": None,
    }


HOSTS = [
    host(
        "10.10.10.1",
        "fw01.muster.local",
        None,
        None,
        "network-device",
        [22, 53, 443],
        ["DNS + SSH (router/firewall)"],
        {"22": "SSH-2.0-OpenSSH_9.6"},
    ),
    host(
        "10.10.10.2",
        "core-sw01",
        "e0:63:da:11:22:01",
        "Ubiquiti",
        "network-device",
        [22, 23, 443],
        ["Telnet open"],
    ),
    host(
        "10.10.10.10",
        "mgmt01.muster.local",
        "52:54:00:aa:00:10",
        "QEMU/KVM",
        "linux",
        [22, 443],
        ["Linux SSH banner (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13)"],
        {"22": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"},
    ),
    host(
        "10.10.20.10",
        "dc01.muster.local",
        "00:15:5d:01:00:10",
        "Microsoft Hyper-V",
        "windows",
        [53, 135, 139, 445, 3389, 5985],
        ["MS RPC + SMB open", "RDP open", "WinRM open"],
    ),
    host(
        "10.10.20.11",
        "file01.muster.local",
        "00:15:5d:01:00:11",
        "Microsoft Hyper-V",
        "windows",
        [135, 139, 445, 5985],
        ["MS RPC + SMB open", "WinRM open"],
    ),
    host(
        "10.10.20.20",
        "web01.muster.local",
        "52:54:00:aa:20:20",
        "QEMU/KVM",
        "linux",
        [22, 80, 443],
        ["Linux SSH banner (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3)"],
        {"22": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
    ),
    host(
        "10.10.20.30",
        "nvr01.muster.local",
        "52:54:00:aa:20:30",
        "QEMU/KVM",
        "linux",
        [22, 443],
        ["OpenSSH banner"],
        {"22": "SSH-2.0-OpenSSH_8.9"},
    ),
    host(
        "10.10.20.77",
        None,
        "44:19:b6:7f:00:77",
        "Hikvision",
        "camera",
        [80, 554, 8000],
        ["RTSP port open", "answers RTSP OPTIONS", "camera vendor (Hikvision)"],
        rtsp=rtsp("10.10.20.77", "basic", "Hikvision-Webs"),
    ),
    host(
        "10.10.30.11",
        "cam-entrance",
        "ac:cc:8e:00:30:11",
        "Axis Communications",
        "camera",
        [80, 443, 554],
        ["RTSP port open", "answers RTSP OPTIONS", "camera vendor (Axis)"],
        rtsp=rtsp("10.10.30.11", "digest", "AXIS P3265-LVE"),
    ),
    host(
        "10.10.30.12",
        "cam-parking",
        "ac:cc:8e:00:30:12",
        "Axis Communications",
        "camera",
        [80, 554],
        ["RTSP port open", "answers RTSP OPTIONS", "camera vendor (Axis)"],
        rtsp=rtsp("10.10.30.12", "none", "AXIS M3106-L"),
    ),
    host(
        "10.10.30.13",
        "cam-storage",
        "44:19:b6:00:30:99",
        "Hikvision",
        "camera",
        [80, 554, 8000],
        ["RTSP port open", "answers RTSP OPTIONS", "camera vendor (Hikvision)"],
        rtsp=rtsp("10.10.30.13", "digest", "Hikvision-Webs"),
    ),
    host(
        "10.10.40.20",
        "printer-1og",
        "00:1b:a9:40:00:20",
        None,
        "printer",
        [80, 631, 9100],
        ["JetDirect port open", "IPP open"],
    ),
    host(
        "10.10.40.55",
        "DESKTOP-K7Q2M",
        "3c:52:82:40:00:55",
        None,
        "windows",
        [135, 445],
        ["MS RPC + SMB open"],
    ),
    host("10.10.40.101", "NB-MAYER", "3c:52:82:40:01:01", None, "windows", [135, 445], ["MS RPC + SMB open"]),
    host("10.10.40.102", "NB-HUBER", "3c:52:82:40:01:02", None, "windows", [135, 445], ["MS RPC + SMB open"]),
]


def rtsp_findings():
    out = []
    for h in HOSTS:
        r = h["rtsp"]
        if not r:
            continue
        target = f"{r['ip']}:554"
        if r["auth"] == "none":
            out.append(
                {
                    "severity": "critical",
                    "source": "camera",
                    "target": target,
                    "message": "RTSP stream accessible without login",
                }
            )
        elif r["auth"] == "basic":
            out.append(
                {
                    "severity": "warning",
                    "source": "camera",
                    "target": target,
                    "message": "RTSP offers only Basic auth (password sent base64-encoded, "
                    "effectively cleartext)",
                }
            )
    return out


def ts(delta: timedelta = timedelta()) -> str:
    return (NOW - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


HEALTH = {
    "dc01": {
        "hostname": "DC01",
        "os": "windows",
        "os_version": "Windows Server 2022 Standard 10.0.20348",
        "collected_at": ts(timedelta(minutes=12)),
        "uptime_seconds": 9 * 86400,
        "cpu_load_percent": 7,
        "memory": {"total_mb": 8192, "used_percent": 54.3},
        "disks": [{"mount": "C:", "total_gb": 126.9, "used_percent": 48.1}],
        "services": [
            {"name": "NTDS", "state": "running"},
            {"name": "DNS", "state": "running"},
            {"name": "W32Time", "state": "running"},
        ],
        "pending_updates": 0,
        "reboot_required": False,
        "failed_logins_24h": 3,
        "errors_24h": 1,
    },
    "file01": {
        "hostname": "FILE01",
        "os": "windows",
        "os_version": "Windows Server 2019 Standard 10.0.17763",
        "collected_at": ts(timedelta(minutes=8)),
        "uptime_seconds": 74 * 86400,
        "cpu_load_percent": 22,
        "memory": {"total_mb": 16384, "used_percent": 71.0},
        "disks": [
            {"mount": "C:", "total_gb": 99.4, "used_percent": 66.0},
            {"mount": "D:", "total_gb": 2047.9, "used_percent": 93.4},
        ],
        "services": [
            {"name": "LanmanServer", "state": "running"},
            {"name": "VeeamAgent", "state": "stopped"},
        ],
        "pending_updates": 4,
        "reboot_required": True,
        "failed_logins_24h": 0,
        "errors_24h": 6,
    },
    "web01": {
        "hostname": "web01.muster.local",
        "os": "linux",
        "os_version": "Debian GNU/Linux 12",
        "collected_at": ts(timedelta(minutes=3)),
        "uptime_seconds": 31 * 86400,
        "cpu_load_percent": 35.5,
        "memory": {"total_mb": 3915, "used_percent": 82.1},
        "disks": [{"mount": "/", "total_gb": 39.0, "used_percent": 84.0}],
        "services": [{"name": "nginx", "state": "running"}, {"name": "sshd", "state": "running"}],
        "pending_updates": 12,
        "reboot_required": True,
        "failed_logins_24h": 342,
        "errors_24h": 4,
    },
    "mgmt01": {
        "hostname": "mgmt01.muster.local",
        "os": "linux",
        "os_version": "Ubuntu 24.04.1 LTS",
        "collected_at": ts(timedelta(days=3, hours=4)),
        "uptime_seconds": 12 * 86400,
        "cpu_load_percent": 3.1,
        "memory": {"total_mb": 1987, "used_percent": 41.0},
        "disks": [{"mount": "/", "total_gb": 19.5, "used_percent": 37.2}],
        "services": [{"name": "sshd", "state": "running"}],
        "pending_updates": 0,
        "reboot_required": False,
        "failed_logins_24h": 0,
        "errors_24h": 0,
    },
}


def main() -> None:
    (OUT / "health").mkdir(parents=True, exist_ok=True)
    scan = {
        "tool": "infrawatch demo",
        "generated": ts(),
        "targets": ["10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24", "10.10.40.0/23"],
        "hosts": HOSTS,
        "findings": rtsp_findings(),
    }
    (OUT / "scan.json").write_text(json.dumps(scan, indent=2), encoding="utf-8")
    for name, data in HEALTH.items():
        (OUT / "health" / f"{name}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"demo data written to {OUT}")


if __name__ == "__main__":
    main()
