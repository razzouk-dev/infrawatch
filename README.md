<div align="center">

# infrawatch

**Network inventory · IP plan audit · IP camera security checks · Linux & Windows health monitoring**

*Compare what your network documentation says with what is actually on the wire, and get one clear report of every difference.*

[![CI](https://github.com/razzouk-dev/infrawatch/actions/workflows/ci.yml/badge.svg)](https://github.com/razzouk-dev/infrawatch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-555)
![Code style](https://img.shields.io/badge/code%20style-ruff-D7FF64)
![License](https://img.shields.io/badge/license-MIT-green)

**English** · [Deutsch](README.de.md)

<img src="docs/report-screenshot.png" alt="infrawatch HTML report" width="820">

[Example report (HTML)](docs/example-report.html) · [Example report (Markdown)](docs/example-report.md)

</div>

---

## Table of contents

- [Why infrawatch?](#why-infrawatch)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Health agents](#health-agents)
- [Configuration reference](#configuration-reference)
- [Monitoring integration](#monitoring-integration)
- [Project structure](#project-structure)
- [Development](#development)
- [Security and legal notice](#security-and-legal-notice)
- [Roadmap](#roadmap)
- [Author](#author)
- [License](#license)

---

## Why infrawatch?

Small and mid-sized company networks tend to have the same problems:

- The IP address list lives in a spreadsheet that nobody has updated in a long time.
- IP cameras run with factory settings, sit in the office VLAN and stream video without a password.
- A server disk fills up, and nobody notices until a backup fails.

**infrawatch** treats a version-controlled **IP plan (YAML)** as the target state. It compares that plan with the **actual state**, which comes from a network scan and from lightweight agents on Linux and Windows hosts. The output is an actionable list of findings, a self-contained HTML/Markdown report, and monitoring-compatible exit codes.

## Features

| Area | Capabilities |
|---|---|
| **Network discovery** | Asynchronous TCP-connect scanner (up to 4,096 hosts, ~500 concurrent connections) that needs **no root or admin rights**. It grabs service banners, does reverse DNS, and reads MAC addresses and vendors from the OS neighbour table (`/proc/net/arp`, `arp -a`). |
| **Device classification** | Rule-based and **explainable**. Every role (camera, Windows, Linux, printer, network device, IoT) comes with its reasons, e.g. *"RTSP port open, camera vendor (Axis)"*. |
| **IP address management** | Validates the plan itself: overlapping subnets, duplicate VLANs/IPs/MACs, a gateway inside the DHCP pool, reservations outside their subnet. Also shows utilisation per network. |
| **Planned vs. actual audit** | Undocumented static IPs, swapped devices (MAC does not match the reservation), documented devices that are offline, and **cameras outside the video VLAN** (a segmentation breach). |
| **IP camera security** | ONVIF WS-Discovery over multicast, plus RTSP `OPTIONS`/`DESCRIBE` checks (RFC 2326). Reports streams reachable **without authentication** and devices offering only **Basic auth**, and identifies server and model. |
| **Linux agent** | A Bash script with no dependencies. Collects disks, memory, load, systemd services, pending apt/dnf/zypper updates, reboot-required state, and failed SSH logins and errors from journald. Ships as a hardened systemd timer. |
| **Windows agent** | Works with PowerShell 5.1 and 7. Collects disks, memory, CPU, services, pending Windows Updates (WUA COM API), pending reboot (CBS / WU / PendingFileRename), failed logons (event 4625) and system errors. Runs as a scheduled task under SYSTEM and can write to a UNC share. |
| **Reporting** | A self-contained HTML report (no external assets, no JavaScript) or Markdown for wikis and Git. |
| **Monitoring** | Every command returns **Nagios/Icinga-compatible exit codes**, so it drops into Icinga, Checkmk, cron or CI unchanged. |

## Architecture

```mermaid
flowchart LR
    subgraph Hosts
        L["Linux servers<br/>infrawatch-agent.sh<br/>(systemd timer)"]
        W["Windows servers<br/>Get-InfrawatchHealth.ps1<br/>(scheduled task)"]
    end
    subgraph Network
        C["IP cameras / NVR"]
        D["Clients, printers, switches"]
    end
    L -- JSON --> S[("reports/ share")]
    W -- "JSON via SMB" --> S
    P["ipplan.yaml<br/>(target state)"] --> I
    I["infrawatch<br/>collector CLI"] -- "TCP scan · RTSP · ONVIF" --> C
    I -- "TCP scan" --> D
    S --> I
    I --> R["HTML / Markdown report"]
    I --> M["Exit code → Icinga / Checkmk"]
```

**Design decisions**

- **No database, no daemon.** Each agent writes one JSON file per host **atomically** (temp file + rename), and the collector is a stateless CLI. That keeps it easy to run, back up, version and audit.
- **Least privilege.** The scanner uses plain TCP connects with no raw sockets. The systemd unit runs with `ProtectSystem=strict`, `NoNewPrivileges` and `PrivateTmp`. The Docker image runs as a non-root user.
- **Graceful degradation.** If an agent cannot run a check (missing rights, no journald), it reports `-1`, and the collector ignores that value instead of raising a false alarm.

## Quick start

**Requirements:** Python 3.10 or newer, on Linux or Windows.

```bash
git clone https://github.com/razzouk-dev/infrawatch.git
cd infrawatch
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Run the demo. Its data set contains deliberate problems, so every check has something to report:

```bash
python examples/generate_demo.py
infrawatch report --plan examples/ipplan.yaml \
                  --scan examples/demo/scan.json \
                  --health examples/demo/health \
                  -o report.html
```

## Usage

```text
infrawatch scan     <targets...>         discover hosts in networks / ranges
infrawatch rtsp     <ip>                 check a single camera / NVR
infrawatch onvif                         find ONVIF cameras via WS-Discovery
infrawatch ipam     validate <plan>      check the IP plan for errors
infrawatch ipam     audit <plan> <scan>  compare the IP plan with a scan
infrawatch health   <paths...>           evaluate agent reports
infrawatch report   [options]            generate HTML / Markdown report
```

### Scan a network

```bash
infrawatch scan 10.10.30.0/24 --rtsp -o video.scan.json
infrawatch scan 10.10.20.0/24 10.10.40.0/23 -p 22,80,443,3389,8000-8010 --timeout 0.5
infrawatch scan 192.168.1.10-192.168.1.50 --no-dns
```

```text
10.10.30.11      camera          cam-entrance                   80,443,554
10.10.30.12      camera          cam-parking                    80,554

CRITICAL [camera] 10.10.30.12:554: RTSP stream accessible without login
```

| Option | Default | Description |
|---|---|---|
| `-p, --ports` | built-in set of 19 ports | Ports or ranges, e.g. `22,80,8000-8010` |
| `-t, --timeout` | `1.0` (Windows: `2.5`) | Connect timeout in seconds |
| `-c, --concurrency` | `512` | Maximum parallel connections |
| `--rtsp` | off | Probe RTSP services for authentication issues |
| `--no-dns` | off | Skip reverse DNS lookups |
| `--plan` | none | Load the custom vendor table from an IP plan |
| `-o, --output` | none | Write the result as JSON |

### Discover and check cameras

```bash
infrawatch onvif --timeout 5
infrawatch rtsp 10.10.30.12
infrawatch rtsp 10.10.30.12 --path /axis-media/media.amp --json
```

### Validate and audit the IP plan

```bash
infrawatch ipam validate examples/ipplan.yaml
infrawatch ipam audit    examples/ipplan.yaml video.scan.json
```

```text
CRITICAL [ipam] 10.10.20.77: camera outside video VLAN (found in Server)
CRITICAL [ipam] 10.10.30.13 (cam-storage): MAC 44:19:b6:00:30:99 does not match documented 44:19:b6:00:30:13 (cam-storage) - device swapped or IP conflict
WARNING  [ipam] 10.10.40.55 (DESKTOP-K7Q2M): undocumented static address in Office (role: windows)
```

### Generate a report

```bash
infrawatch report --plan ipplan.yaml --scan video.scan.json --health /srv/infrawatch/reports -o report.html
infrawatch report --plan ipplan.yaml --scan video.scan.json -f md -o NETWORK.md
```

## Health agents

### Linux

Supported: Debian/Ubuntu, RHEL/Alma/Rocky, SUSE.

```bash
# Install as a systemd timer (runs hourly)
sudo ./agents/linux/install.sh --services "sshd nginx docker"

# Or run once
./agents/linux/infrawatch-agent.sh -s "sshd cron" -x '^/(snap|mnt)' -o /srv/infrawatch/reports
```

| Option | Description |
|---|---|
| `-o, --output DIR` | Write `DIR/<hostname>.json` atomically (default: stdout) |
| `-s, --services "a b"` | Services that must be running (env: `INFRAWATCH_SERVICES`) |
| `-x, --exclude REGEX` | Mount points to ignore (env: `INFRAWATCH_EXCLUDE_MOUNTS`) |
| `--no-updates` | Skip the package update check |

### Windows

Supported: Windows Server 2016 and later, Windows 10/11, PowerShell 5.1 or 7.

```powershell
# Register as an hourly scheduled task (elevated PowerShell)
.\agents\windows\Register-InfrawatchTask.ps1 -OutputPath \\srv-mgmt\infrawatch$\reports -Services Spooler,W32Time

# Or run once
.\agents\windows\Get-InfrawatchHealth.ps1 -Services NTDS,DNS -SkipUpdates
```

> **Note:** When the task runs as SYSTEM and writes to a UNC share, the **computer account** (`DOMAIN\HOST$`) needs write access. A common setup gives *Domain Computers* the *Modify* right on the reports folder only.

### Evaluate the reports

```bash
infrawatch health /srv/infrawatch/reports --thresholds examples/thresholds.yaml
```

## Configuration reference

### IP plan (`ipplan.yaml`)

```yaml
site: Example Ltd - Head office

vendors:                       # optional: extra MAC prefixes (OUI) for classification
  "44:19:b6": Hikvision

networks:
  - name: Video
    vlan: 30                   # 1-4094, must be unique
    cidr: 10.10.30.0/24        # network address, no host bits
    gateway: 10.10.30.1
    dhcp: 10.10.30.100-10.10.30.150   # optional
    expected_roles: [camera]   # anything else found here is a finding
    reservations:
      - { ip: 10.10.30.11, name: cam-entrance, mac: "ac:cc:8e:00:30:11" }
```

A complete example is in [`examples/ipplan.yaml`](examples/ipplan.yaml).

### Thresholds (`thresholds.yaml`)

| Key | Default | Meaning |
|---|---|---|
| `disk_warning` / `disk_critical` | 80 / 90 | Disk usage in % |
| `memory_warning` / `memory_critical` | 90 / 97 | Memory usage in % |
| `cpu_warning` | 90 | CPU load in % |
| `updates_warning` / `updates_critical` | 1 / 30 | Number of pending updates |
| `failed_logins_warning` / `failed_logins_critical` | 20 / 200 | Failed logins in 24 h |
| `errors_warning` | 50 | Error log entries in 24 h |
| `uptime_warning_days` | 60 | Info message for long uptime (missing patches) |
| `stale_hours` | 26 | Report older than this means the agent is not running |

Unknown keys are rejected, so a typo cannot silently fall back to a default.

### Agent report schema

```json
{
  "hostname": "srv-file01",
  "os": "windows",
  "collected_at": "2026-12-13T07:00:00Z",
  "uptime_seconds": 86400,
  "cpu_load_percent": 12.5,
  "memory": { "total_mb": 16384, "used_percent": 61.2 },
  "disks": [{ "mount": "C:", "total_gb": 237.9, "used_percent": 71.4 }],
  "services": [{ "name": "Spooler", "state": "running" }],
  "pending_updates": 3,
  "reboot_required": false,
  "failed_logins_24h": 0,
  "errors_24h": 2
}
```

Any other tool can produce this format and feed it into `infrawatch health`.

## Monitoring integration

| Exit code | State | Meaning |
|:---:|---|---|
| `0` | OK | No findings (or info only) |
| `1` | WARNING | At least one warning |
| `2` | CRITICAL | At least one critical finding |
| `3` | UNKNOWN | Invalid input, e.g. a broken IP plan or a missing file |

```bash
# Icinga 2 CheckCommand, cron job or CI step
infrawatch health /srv/infrawatch/reports
infrawatch ipam audit /etc/infrawatch/ipplan.yaml /var/lib/infrawatch/latest.scan.json
```

### Docker

```bash
docker build -t infrawatch .
docker run --rm --network host -v "$PWD/data:/data" infrawatch scan 10.10.30.0/24 --rtsp -o /data/video.scan.json
```

`--network host` lets the scanner see the real LAN and its ARP table.

## Project structure

```text
infrawatch/
├── src/infrawatch/
│   ├── scanner.py      async TCP scanner, ARP parsing (Linux/Windows), target expansion
│   ├── classify.py     explainable device classification, OUI vendor table
│   ├── rtsp.py         RTSP client (OPTIONS/DESCRIBE), auth detection, evaluation
│   ├── onvif.py        ONVIF WS-Discovery (SOAP over UDP multicast)
│   ├── ipam.py         IP plan model, validation, utilisation, planned-vs-actual audit
│   ├── health.py       agent report evaluation with configurable thresholds
│   ├── report.py       HTML / Markdown rendering, exit codes
│   └── cli.py          command line interface
├── agents/
│   ├── linux/          Bash agent, systemd service + timer, installer
│   └── windows/        PowerShell agent, scheduled task registration
├── tests/              pytest suite (fake RTSP camera, real localhost sockets)
├── examples/           IP plan, thresholds, demo data generator
├── docs/               example reports and screenshot
├── .github/workflows/  CI pipeline
└── Dockerfile
```

## Development

```bash
pip install -e ".[dev]"
pytest -v                       # 48 unit and integration tests
ruff check . && ruff format --check .
shellcheck agents/linux/*.sh
```

**The tests use real network I/O, not just mocks.** The RTSP tests start a minimal RTSP server on localhost and cover all three authentication cases (none, Basic, Digest). The scanner tests connect to real sockets.

**CI pipeline** (GitHub Actions):

- `ruff` lint and format check
- `pytest` on **Ubuntu and Windows** × Python **3.10, 3.12 and 3.13**
- `shellcheck` for the Bash agent, `PSScriptAnalyzer` for the PowerShell agent
- Both agents run on real runners, and their output is validated with `infrawatch health`

## Security and legal notice

> [!IMPORTANT]
> Scan only networks you own or have **explicit written permission** to test.

- The scanner uses ordinary TCP connections and **never tries to log in**.
- The RTSP check sends only `OPTIONS` and `DESCRIBE`, **without credentials**.
- Scan results and reports contain internal network details. The `.gitignore` keeps them out of commits, so treat them as confidential.

## Roadmap

- [ ] SNMP v2c/v3: map MAC addresses to switch ports, LLDP neighbours
- [ ] Scan diff: what is new on the network since the last run?
- [ ] Export the IP plan to [NetBox](https://github.com/netbox-community/netbox)
- [ ] TLS certificate checks (expiry, self-signed) for device web interfaces
- [ ] ONVIF `GetDeviceInformation` for firmware inventory

Contributions and suggestions are welcome. Please open an issue first to discuss larger changes.

## Author

**Noreddine Razzouk**
Mathematician with a focus on IT infrastructure, networking and Linux/Windows system administration.

[![GitHub](https://img.shields.io/badge/GitHub-razzouk--dev-181717?logo=github)](https://github.com/razzouk-dev)

## License

Released under the [MIT License](LICENSE).
