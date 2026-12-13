# Network report - Example Corp - Head Office

Generated 2026-12-13 20:25 UTC by infrawatch.

## Summary

- Hosts discovered: **15** (windows: 5, camera: 4, linux: 3, network-device: 2, printer: 1)
- Findings: **7 critical**, 10 warning, 1 info

## IP plan utilization

| Network | CIDR | Usable | Reserved | DHCP pool | Discovered | Planned % |
|---|---|---|---|---|---|---|
| Management | 10.10.10.0/24 | 254 | 4 | 0 | 3 | 1.6% |
| Server | 10.10.20.0/24 | 254 | 4 | 0 | 5 | 1.6% |
| Video | 10.10.30.0/24 | 254 | 3 | 0 | 3 | 1.2% |
| Office | 10.10.40.0/23 | 510 | 2 | 357 | 4 | 70.4% |

## Findings

| Severity | Source | Target | Message |
|---|---|---|---|
| CRITICAL | camera | 10.10.30.12:554 | RTSP stream accessible without login |
| CRITICAL | health | FILE01 | disk D: 93% full |
| CRITICAL | health | FILE01 | service VeeamAgent is stopped |
| CRITICAL | health | mgmt01.muster.local | report is 76h old - agent not running? |
| CRITICAL | health | web01.muster.local | 342 failed logins in 24h - brute force? |
| CRITICAL | ipam | 10.10.20.77 | camera outside video VLAN (found in Server) |
| CRITICAL | ipam | 10.10.30.13 (cam-storage) | MAC 44:19:b6:00:30:99 does not match documented 44:19:b6:00:30:13 (cam-storage) - device swapped or IP conflict |
| WARNING | camera | 10.10.20.77:554 | RTSP offers only Basic auth (password sent base64-encoded, effectively cleartext) |
| WARNING | health | FILE01 | 4 pending updates |
| WARNING | health | FILE01 | reboot required |
| WARNING | health | web01.muster.local | disk / 84% full |
| WARNING | health | web01.muster.local | 12 pending updates |
| WARNING | health | web01.muster.local | reboot required |
| WARNING | ipam | 10.10.10.3 (access-sw01) | documented device not reachable |
| WARNING | ipam | 10.10.20.77 | undocumented static address in Server (role: camera) |
| WARNING | ipam | 10.10.40.21 (printer-eg) | documented device not reachable |
| WARNING | ipam | 10.10.40.55 (DESKTOP-K7Q2M) | undocumented static address in Office (role: windows) |
| INFO | health | FILE01 | uptime 74 days - kernel/OS patches applied? |

## Hosts

| IP | Name | MAC | Vendor | Role | Open ports | Network |
|---|---|---|---|---|---|---|
| 10.10.10.1 | fw01.muster.local |  |  | network-device | 22, 53, 443 | Management |
| 10.10.10.2 | core-sw01 | e0:63:da:11:22:01 | Ubiquiti | network-device | 22, 23, 443 | Management |
| 10.10.10.10 | mgmt01.muster.local | 52:54:00:aa:00:10 | QEMU/KVM | linux | 22, 443 | Management |
| 10.10.20.10 | dc01.muster.local | 00:15:5d:01:00:10 | Microsoft Hyper-V | windows | 53, 135, 139, 445, 3389, 5985 | Server |
| 10.10.20.11 | file01.muster.local | 00:15:5d:01:00:11 | Microsoft Hyper-V | windows | 135, 139, 445, 5985 | Server |
| 10.10.20.20 | web01.muster.local | 52:54:00:aa:20:20 | QEMU/KVM | linux | 22, 80, 443 | Server |
| 10.10.20.30 | nvr01.muster.local | 52:54:00:aa:20:30 | QEMU/KVM | linux | 22, 443 | Server |
| 10.10.20.77 |  | 44:19:b6:7f:00:77 | Hikvision | camera | 80, 554, 8000 | Server |
| 10.10.30.11 | cam-entrance | ac:cc:8e:00:30:11 | Axis Communications | camera | 80, 443, 554 | Video |
| 10.10.30.12 | cam-parking | ac:cc:8e:00:30:12 | Axis Communications | camera | 80, 554 | Video |
| 10.10.30.13 | cam-storage | 44:19:b6:00:30:99 | Hikvision | camera | 80, 554, 8000 | Video |
| 10.10.40.20 | printer-1og | 00:1b:a9:40:00:20 |  | printer | 80, 631, 9100 | Office |
| 10.10.40.55 | DESKTOP-K7Q2M | 3c:52:82:40:00:55 |  | windows | 135, 445 | Office |
| 10.10.40.101 | NB-MAYER | 3c:52:82:40:01:01 |  | windows | 135, 445 | Office |
| 10.10.40.102 | NB-HUBER | 3c:52:82:40:01:02 |  | windows | 135, 445 | Office |
