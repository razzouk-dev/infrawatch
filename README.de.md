<div align="center">

# infrawatch

**Netzwerk-Inventar · IP-Plan-Audit · Sicherheitscheck für IP-Kameras · Health-Monitoring für Linux und Windows**

*Vergleicht, was in der Netzwerkdokumentation steht, mit dem, was tatsächlich im Netz läuft, und zeigt jede Abweichung in einem übersichtlichen Report.*

[![CI](https://github.com/razzouk-dev/infrawatch/actions/workflows/ci.yml/badge.svg)](https://github.com/razzouk-dev/infrawatch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Plattformen](https://img.shields.io/badge/plattform-Linux%20%7C%20Windows-555)
![Code style](https://img.shields.io/badge/code%20style-ruff-D7FF64)
![Lizenz](https://img.shields.io/badge/lizenz-MIT-green)

[English](README.md) · **Deutsch**

<img src="docs/report-screenshot.png" alt="infrawatch HTML-Report" width="820">

[Beispielreport (HTML)](docs/example-report.html) · [Beispielreport (Markdown)](docs/example-report.md)

</div>

---

## Inhalt

- [Warum infrawatch?](#warum-infrawatch)
- [Funktionen](#funktionen)
- [Architektur](#architektur)
- [Schnellstart](#schnellstart)
- [Verwendung](#verwendung)
- [Health-Agents](#health-agents)
- [Konfiguration](#konfiguration)
- [Monitoring-Integration](#monitoring-integration)
- [Projektstruktur](#projektstruktur)
- [Entwicklung](#entwicklung)
- [Sicherheit und rechtlicher Hinweis](#sicherheit-und-rechtlicher-hinweis)
- [Roadmap](#roadmap)
- [Autor](#autor)
- [Lizenz](#lizenz)

---

## Warum infrawatch?

In Netzwerken kleiner und mittlerer Unternehmen tauchen immer wieder dieselben Probleme auf:

- Die IP-Adressen stehen in einer Excel-Liste, die schon lange niemand mehr aktualisiert hat.
- IP-Kameras laufen mit Werkseinstellungen im Büro-VLAN und streamen ohne Passwort.
- Eine Server-Festplatte läuft voll, und das fällt erst auf, wenn das Backup scheitert.

**infrawatch** nutzt einen versionierten **IP-Plan (YAML)** als Soll-Zustand. Diesen vergleicht es mit dem **Ist-Zustand**, der aus einem Netzwerkscan und aus schlanken Agents auf Linux- und Windows-Hosts stammt. Heraus kommen eine konkrete Liste von Befunden, ein eigenständiger HTML- oder Markdown-Report und Exit-Codes, die Monitoring-Systeme direkt verstehen.

## Funktionen

| Bereich | Leistung |
|---|---|
| **Netzwerk-Discovery** | Asynchroner TCP-Scanner (bis 4.096 Hosts, rund 500 parallele Verbindungen), der **ohne Root- oder Admin-Rechte** auskommt. Liest Dienst-Banner aus, macht Reverse DNS und holt MAC-Adressen und Hersteller aus der ARP-Tabelle (`/proc/net/arp`, `arp -a`). |
| **Geräteklassifizierung** | Regelbasiert und **nachvollziehbar**. Jede Rolle (Kamera, Windows, Linux, Drucker, Netzwerkgerät, IoT) wird begründet, z. B. *„RTSP port open, camera vendor (Axis)“*. |
| **IP-Adressverwaltung** | Prüft den Plan selbst: überlappende Netze, doppelte VLANs, IPs oder MACs, Gateway im DHCP-Pool, Reservierungen außerhalb des Netzes. Zeigt außerdem die Auslastung pro Netz. |
| **Soll/Ist-Abgleich** | Undokumentierte statische IPs, getauschte Geräte (MAC passt nicht zur Reservierung), dokumentierte Geräte, die nicht erreichbar sind, und **Kameras außerhalb des Video-VLANs** (Verstoß gegen die Segmentierung). |
| **Sicherheit von IP-Kameras** | ONVIF-WS-Discovery per Multicast und RTSP-Prüfung mit `OPTIONS`/`DESCRIBE` (RFC 2326). Meldet Streams, die **ohne Anmeldung** erreichbar sind, und Geräte, die nur **Basic-Auth** anbieten. Erkennt Server und Modell. |
| **Linux-Agent** | Bash-Skript ohne Abhängigkeiten. Erfasst Festplatten, RAM, Last, systemd-Dienste, offene Updates (apt/dnf/zypper), ob ein Neustart nötig ist sowie fehlgeschlagene SSH-Logins und Fehler aus dem Journal. Läuft als gehärteter systemd-Timer. |
| **Windows-Agent** | Läuft mit PowerShell 5.1 und 7. Erfasst Festplatten, RAM, CPU, Dienste, offene Windows-Updates (WUA-COM-API), ausstehende Neustarts (CBS, WU, PendingFileRename), fehlgeschlagene Anmeldungen (Event 4625) und Systemfehler. Läuft als geplante Aufgabe unter SYSTEM und kann auf eine UNC-Freigabe schreiben. |
| **Reporting** | Eigenständiger HTML-Report (keine externen Ressourcen, kein JavaScript) oder Markdown für Wiki und Git. |
| **Monitoring** | Jeder Befehl liefert **Exit-Codes nach Nagios/Icinga-Konvention** und läuft dadurch unverändert in Icinga, Checkmk, Cron oder einer CI-Pipeline. |

## Architektur

```mermaid
flowchart LR
    subgraph Hosts
        L["Linux-Server<br/>infrawatch-agent.sh<br/>(systemd-Timer)"]
        W["Windows-Server<br/>Get-InfrawatchHealth.ps1<br/>(geplante Aufgabe)"]
    end
    subgraph Netzwerk
        C["IP-Kameras / NVR"]
        D["Clients, Drucker, Switches"]
    end
    L -- JSON --> S[("reports/-Freigabe")]
    W -- "JSON über SMB" --> S
    P["ipplan.yaml<br/>(Soll-Zustand)"] --> I
    I["infrawatch<br/>Collector-CLI"] -- "TCP-Scan · RTSP · ONVIF" --> C
    I -- "TCP-Scan" --> D
    S --> I
    I --> R["HTML-/Markdown-Report"]
    I --> M["Exit-Code → Icinga / Checkmk"]
```

**Designentscheidungen**

- **Keine Datenbank, kein Dienst.** Jeder Agent schreibt pro Host **atomar** eine JSON-Datei (temporäre Datei + Umbenennen), und der Collector ist ein zustandsloses Kommandozeilenprogramm. So bleibt alles einfach zu betreiben, zu sichern, zu versionieren und zu prüfen.
- **Minimale Rechte.** Der Scanner nutzt normale TCP-Verbindungen ohne Raw-Sockets. Die systemd-Unit läuft mit `ProtectSystem=strict`, `NoNewPrivileges` und `PrivateTmp`. Das Docker-Image läuft nicht als root.
- **Robust bei fehlenden Daten.** Kann ein Agent eine Prüfung nicht ausführen (fehlende Rechte, kein journald), meldet er `-1`. Der Collector ignoriert diesen Wert, statt einen Fehlalarm auszulösen.

## Schnellstart

**Voraussetzung:** Python 3.10 oder neuer, unter Linux oder Windows.

```bash
git clone https://github.com/razzouk-dev/infrawatch.git
cd infrawatch
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Starte die Demo. Ihre Daten enthalten absichtlich Fehler, damit jede Prüfung etwas zu melden hat:

```bash
python examples/generate_demo.py
infrawatch report --plan examples/ipplan.yaml \
                  --scan examples/demo/scan.json \
                  --health examples/demo/health \
                  -o report.html
```

## Verwendung

```text
infrawatch scan     <ziele...>            Hosts in Netzen / Bereichen finden
infrawatch rtsp     <ip>                  einzelne Kamera / einzelnen NVR prüfen
infrawatch onvif                          ONVIF-Kameras per WS-Discovery finden
infrawatch ipam     validate <plan>       IP-Plan auf Fehler prüfen
infrawatch ipam     audit <plan> <scan>   IP-Plan mit Scan abgleichen
infrawatch health   <pfade...>            Agent-Reports auswerten
infrawatch report   [optionen]            HTML-/Markdown-Report erzeugen
```

### Netzwerk scannen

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

| Option | Standard | Beschreibung |
|---|---|---|
| `-p, --ports` | eingebaute Liste mit 19 Ports | Ports oder Bereiche, z. B. `22,80,8000-8010` |
| `-t, --timeout` | `1.0` (Windows: `2.5`) | Verbindungs-Timeout in Sekunden |
| `-c, --concurrency` | `512` | Maximale Zahl paralleler Verbindungen |
| `--rtsp` | aus | RTSP-Dienste auf Probleme bei der Anmeldung prüfen |
| `--no-dns` | aus | Reverse-DNS-Abfragen überspringen |
| `--plan` | keiner | Eigene Herstellertabelle aus einem IP-Plan laden |
| `-o, --output` | keiner | Ergebnis als JSON speichern |

### Kameras finden und prüfen

```bash
infrawatch onvif --timeout 5
infrawatch rtsp 10.10.30.12
infrawatch rtsp 10.10.30.12 --path /axis-media/media.amp --json
```

### IP-Plan prüfen und abgleichen

```bash
infrawatch ipam validate examples/ipplan.yaml
infrawatch ipam audit    examples/ipplan.yaml video.scan.json
```

```text
CRITICAL [ipam] 10.10.20.77: camera outside video VLAN (found in Server)
CRITICAL [ipam] 10.10.30.13 (cam-storage): MAC 44:19:b6:00:30:99 does not match documented 44:19:b6:00:30:13 (cam-storage) - device swapped or IP conflict
WARNING  [ipam] 10.10.40.55 (DESKTOP-K7Q2M): undocumented static address in Office (role: windows)
```

### Report erzeugen

```bash
infrawatch report --plan ipplan.yaml --scan video.scan.json --health /srv/infrawatch/reports -o report.html
infrawatch report --plan ipplan.yaml --scan video.scan.json -f md -o NETZWERK.md
```

## Health-Agents

### Linux

Unterstützt: Debian/Ubuntu, RHEL/Alma/Rocky, SUSE.

```bash
# Als systemd-Timer installieren (läuft stündlich)
sudo ./agents/linux/install.sh --services "sshd nginx docker"

# Oder einmalig ausführen
./agents/linux/infrawatch-agent.sh -s "sshd cron" -x '^/(snap|mnt)' -o /srv/infrawatch/reports
```

| Option | Beschreibung |
|---|---|
| `-o, --output DIR` | Schreibt `DIR/<hostname>.json` atomar (Standard: Standardausgabe) |
| `-s, --services "a b"` | Dienste, die laufen müssen (Umgebungsvariable: `INFRAWATCH_SERVICES`) |
| `-x, --exclude REGEX` | Mountpunkte, die ignoriert werden (Umgebungsvariable: `INFRAWATCH_EXCLUDE_MOUNTS`) |
| `--no-updates` | Prüfung auf Paket-Updates überspringen |

### Windows

Unterstützt: Windows Server 2016 und neuer, Windows 10/11, PowerShell 5.1 oder 7.

```powershell
# Als stündliche geplante Aufgabe registrieren (PowerShell als Administrator)
.\agents\windows\Register-InfrawatchTask.ps1 -OutputPath \\srv-mgmt\infrawatch$\reports -Services Spooler,W32Time

# Oder einmalig ausführen
.\agents\windows\Get-InfrawatchHealth.ps1 -Services NTDS,DNS -SkipUpdates
```

> **Hinweis:** Wenn die Aufgabe als SYSTEM läuft und auf eine UNC-Freigabe schreibt, braucht das **Computerkonto** (`DOMÄNE\HOST$`) Schreibrechte. Üblich ist, der Gruppe *Domänencomputer* das Recht *Ändern* nur auf dem Report-Ordner zu geben.

### Reports auswerten

```bash
infrawatch health /srv/infrawatch/reports --thresholds examples/thresholds.yaml
```

## Konfiguration

### IP-Plan (`ipplan.yaml`)

```yaml
site: Musterfirma GmbH - Hauptsitz

vendors:                       # optional: weitere MAC-Präfixe (OUI) für die Klassifizierung
  "44:19:b6": Hikvision

networks:
  - name: Video
    vlan: 30                   # 1-4094, muss eindeutig sein
    cidr: 10.10.30.0/24        # Netzadresse ohne Host-Bits
    gateway: 10.10.30.1
    dhcp: 10.10.30.100-10.10.30.150   # optional
    expected_roles: [camera]   # alles andere in diesem Netz ist ein Befund
    reservations:
      - { ip: 10.10.30.11, name: cam-entrance, mac: "ac:cc:8e:00:30:11" }
```

Ein vollständiges Beispiel steht in [`examples/ipplan.yaml`](examples/ipplan.yaml).

### Schwellwerte (`thresholds.yaml`)

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `disk_warning` / `disk_critical` | 80 / 90 | Festplattenbelegung in % |
| `memory_warning` / `memory_critical` | 90 / 97 | Arbeitsspeicherbelegung in % |
| `cpu_warning` | 90 | CPU-Last in % |
| `updates_warning` / `updates_critical` | 1 / 30 | Anzahl offener Updates |
| `failed_logins_warning` / `failed_logins_critical` | 20 / 200 | Fehlgeschlagene Anmeldungen in 24 h |
| `errors_warning` | 50 | Fehlereinträge im Log in 24 h |
| `uptime_warning_days` | 60 | Hinweis bei langer Laufzeit (fehlende Patches) |
| `stale_hours` | 26 | Ist der Report älter, läuft der Agent vermutlich nicht |

Unbekannte Schlüssel werden abgelehnt. Ein Tippfehler führt also nicht unbemerkt zum Standardwert.

### Format der Agent-Reports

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

Auch andere Werkzeuge können dieses Format erzeugen und an `infrawatch health` übergeben.

## Monitoring-Integration

| Exit-Code | Status | Bedeutung |
|:---:|---|---|
| `0` | OK | Keine Befunde (oder nur Hinweise) |
| `1` | WARNING | Mindestens eine Warnung |
| `2` | CRITICAL | Mindestens ein kritischer Befund |
| `3` | UNKNOWN | Ungültige Eingabe, z. B. fehlerhafter IP-Plan oder fehlende Datei |

```bash
# Icinga-2-CheckCommand, Cronjob oder CI-Schritt
infrawatch health /srv/infrawatch/reports
infrawatch ipam audit /etc/infrawatch/ipplan.yaml /var/lib/infrawatch/latest.scan.json
```

### Docker

```bash
docker build -t infrawatch .
docker run --rm --network host -v "$PWD/data:/data" infrawatch scan 10.10.30.0/24 --rtsp -o /data/video.scan.json
```

Mit `--network host` sieht der Scanner das echte LAN und dessen ARP-Tabelle.

## Projektstruktur

```text
infrawatch/
├── src/infrawatch/
│   ├── scanner.py      asynchroner TCP-Scanner, ARP-Auswertung (Linux/Windows), Zielbereiche
│   ├── classify.py     nachvollziehbare Geräteklassifizierung, OUI-Herstellertabelle
│   ├── rtsp.py         RTSP-Client (OPTIONS/DESCRIBE), Erkennung der Anmeldung, Bewertung
│   ├── onvif.py        ONVIF-WS-Discovery (SOAP über UDP-Multicast)
│   ├── ipam.py         IP-Plan-Modell, Validierung, Auslastung, Soll/Ist-Abgleich
│   ├── health.py       Auswertung der Agent-Reports mit einstellbaren Schwellwerten
│   ├── report.py       HTML-/Markdown-Ausgabe, Exit-Codes
│   └── cli.py          Kommandozeile
├── agents/
│   ├── linux/          Bash-Agent, systemd-Service + Timer, Installer
│   └── windows/        PowerShell-Agent, Registrierung der geplanten Aufgabe
├── tests/              pytest-Tests (simulierte RTSP-Kamera, echte Sockets auf localhost)
├── examples/           IP-Plan, Schwellwerte, Generator für Demodaten
├── docs/               Beispielreports und Screenshot
├── .github/workflows/  CI-Pipeline
└── Dockerfile
```

## Entwicklung

```bash
pip install -e ".[dev]"
pytest -v                       # 48 Unit- und Integrationstests
ruff check . && ruff format --check .
shellcheck agents/linux/*.sh
```

**Die Tests arbeiten mit echter Netzwerk-Ein- und -Ausgabe, nicht nur mit Mocks.** Die RTSP-Tests starten einen kleinen RTSP-Server auf localhost und decken alle drei Fälle ab (keine Anmeldung, Basic, Digest). Die Scanner-Tests verbinden sich mit echten Sockets.

**CI-Pipeline** (GitHub Actions):

- `ruff` für Linting und Formatprüfung
- `pytest` auf **Ubuntu und Windows** mit Python **3.10, 3.12 und 3.13**
- `shellcheck` für den Bash-Agent, `PSScriptAnalyzer` für den PowerShell-Agent
- Beide Agents laufen auf echten Runnern, und ihre Ausgabe wird mit `infrawatch health` geprüft

## Sicherheit und rechtlicher Hinweis

> [!IMPORTANT]
> Scanne nur Netze, die dir gehören oder für die du eine **ausdrückliche schriftliche Erlaubnis** hast.

- Der Scanner nutzt normale TCP-Verbindungen und **versucht nie, sich anzumelden**.
- Die RTSP-Prüfung sendet nur `OPTIONS` und `DESCRIBE`, und zwar **ohne Zugangsdaten**.
- Scan-Ergebnisse und Reports enthalten interne Netzwerkdetails. Die `.gitignore` hält sie aus Commits heraus. Behandle sie vertraulich.

## Roadmap

- [ ] SNMP v2c/v3: MAC-Adressen den Switch-Ports zuordnen, LLDP-Nachbarn
- [ ] Scan-Vergleich: Was ist seit dem letzten Lauf neu im Netz?
- [ ] Export des IP-Plans nach [NetBox](https://github.com/netbox-community/netbox)
- [ ] Prüfung von TLS-Zertifikaten (Ablaufdatum, selbstsigniert) für Weboberflächen von Geräten
- [ ] ONVIF `GetDeviceInformation` für eine Übersicht der Firmware-Stände

Beiträge und Vorschläge sind willkommen. Bitte eröffne für größere Änderungen zuerst ein Issue.

## Autor

**Noreddine Razzouk**
Mathematiker mit Schwerpunkt IT-Infrastruktur, Netzwerke und Systemadministration unter Linux und Windows.

[![GitHub](https://img.shields.io/badge/GitHub-razzouk--dev-181717?logo=github)](https://github.com/razzouk-dev)

## Lizenz

Veröffentlicht unter der [MIT-Lizenz](LICENSE).
