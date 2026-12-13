"""Command line interface.

Exit codes follow the Nagios/Icinga plugin convention (0 OK, 1 WARNING,
2 CRITICAL, 3 UNKNOWN/usage error) so every sub-command can be dropped into an
existing monitoring system or a cron job unchanged.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .classify import classify_host, register_vendors
from .health import Thresholds, evaluate_all, load_reports
from .ipam import PlanError, audit, load_plan, utilization, validate_plan
from .models import Finding, Host
from .onvif import discover
from .report import exit_code, render_html, render_markdown
from .rtsp import evaluate_rtsp, probe_rtsp
from .scanner import DEFAULT_PORTS, DEFAULT_TIMEOUT, parse_ports, scan_network

EXIT_UNKNOWN = 3

_COLORS = {"critical": "\033[31m", "warning": "\033[33m", "info": "\033[36m"}


def _color(text: str, sev: str) -> str:
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        return f"{_COLORS.get(sev, '')}{text}\033[0m"
    return text


def print_findings(findings: list[Finding]) -> None:
    if not findings:
        print("OK - no findings")
        return
    for f in sorted(findings, key=lambda f: (-int(f.severity), f.target)):
        label = _color(f"{f.severity.label.upper():8}", f.severity.label)
        print(f"{label} [{f.source}] {f.target}: {f.message}")
    counts = {s: sum(1 for f in findings if f.severity.label == s) for s in _COLORS}
    print(f"\n{counts['critical']} critical, {counts['warning']} warning, {counts['info']} info")


def _write_or_print(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"written to {output}", file=sys.stderr)
    else:
        print(text)


def load_scan(path: str) -> tuple[list[Host], list[Finding], list[str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    hosts = [Host.from_dict(h) for h in data.get("hosts", [])]
    findings = [Finding.from_dict(f) for f in data.get("findings", [])]
    return hosts, findings, data.get("targets", [])


# ---------------------------------------------------------------- commands


def cmd_scan(args: argparse.Namespace) -> int:
    if args.plan:
        register_vendors(load_plan(args.plan).vendors)
    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS

    async def run() -> tuple[list[Host], list[Finding]]:
        hosts: list[Host] = []
        for target in args.targets:
            print(f"scanning {target} ({len(ports)} ports) ...", file=sys.stderr)
            hosts += await scan_network(
                target,
                ports,
                timeout=args.timeout,
                concurrency=args.concurrency,
                resolve=not args.no_dns,
            )
        findings: list[Finding] = []
        if args.rtsp:
            rtsp_hosts = [h for h in hosts if {554, 8554} & set(h.open_ports)]
            results = await asyncio.gather(
                *(
                    probe_rtsp(h.ip, 554 if 554 in h.open_ports else 8554, timeout=args.timeout * 3)
                    for h in rtsp_hosts
                )
            )
            for host, res in zip(rtsp_hosts, results, strict=False):
                host.rtsp = res.to_dict()
                host.role, host.role_reasons = classify_host(host)
                findings += evaluate_rtsp(res)
        return hosts, findings

    hosts, findings = asyncio.run(run())
    doc = {
        "tool": f"infrawatch {__version__}",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "targets": args.targets,
        "ports": ports,
        "hosts": [h.to_dict() for h in hosts],
        "findings": [f.to_dict() for f in findings],
    }
    if args.output:
        _write_or_print(json.dumps(doc, indent=2), args.output)
    for h in hosts:
        name = h.hostname or ""
        print(f"{h.ip:<16} {h.role:<15} {name:<30} {','.join(map(str, h.open_ports))}")
    print(f"\n{len(hosts)} hosts up", file=sys.stderr)
    if findings:
        print()
        print_findings(findings)
    return exit_code(findings)


def cmd_rtsp(args: argparse.Namespace) -> int:
    result = asyncio.run(probe_rtsp(args.ip, args.port, args.path, args.timeout))
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        for key, value in result.to_dict().items():
            print(f"{key:>16}: {value}")
    if not result.reachable:
        return 2
    findings = evaluate_rtsp(result)
    if not args.json:
        print()
        print_findings(findings)
    return exit_code(findings)


def cmd_onvif(args: argparse.Namespace) -> int:
    devices = discover(args.timeout, args.interface)
    if args.json:
        print(json.dumps([d.to_dict() for d in devices], indent=2))
    else:
        for d in devices:
            print(f"{d.ip:<16} {d.hardware or '?':<25} {d.name or '':<25} {' '.join(d.xaddrs)}")
        print(f"\n{len(devices)} ONVIF devices found", file=sys.stderr)
    return 0


def cmd_ipam_validate(args: argparse.Namespace) -> int:
    plan = load_plan(args.plan)
    findings = validate_plan(plan)
    print(
        f"{plan.site}: {len(plan.networks)} networks, "
        f"{sum(len(n.reservations) for n in plan.networks)} reservations\n"
    )
    for u in utilization(plan):
        print(f"  {u.network:<20} {u.cidr:<18} {u.percent:>5}% planned")
    print()
    print_findings(findings)
    return exit_code(findings)


def cmd_ipam_audit(args: argparse.Namespace) -> int:
    plan = load_plan(args.plan)
    register_vendors(plan.vendors)
    hosts, _, targets = load_scan(args.scan)
    findings = audit(plan, hosts, targets)
    print_findings(findings)
    return exit_code(findings)


def cmd_health(args: argparse.Namespace) -> int:
    reports = load_reports(args.paths)
    findings = evaluate_all(reports, Thresholds.load(args.thresholds))
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(f"{len(reports)} host reports evaluated\n")
        print_findings(findings)
    return exit_code(findings)


def cmd_report(args: argparse.Namespace) -> int:
    hosts, findings, targets = load_scan(args.scan) if args.scan else ([], [], [])
    plan = load_plan(args.plan) if args.plan else None
    util = None
    if plan:
        findings += validate_plan(plan) + audit(plan, hosts, targets)
        util = utilization(plan, hosts)
    if args.health:
        findings += evaluate_all(load_reports(args.health), Thresholds.load(args.thresholds))
    render = render_markdown if args.format == "md" else render_html
    _write_or_print(render(hosts, findings, plan, util), args.output)
    return exit_code(findings)


# ---------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="infrawatch",
        description="Network inventory, IPAM audit, camera checks and host health monitoring.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="discover hosts in one or more networks")
    s.add_argument("targets", nargs="+", help="CIDR, IP or range (10.0.0.1-10.0.0.50)")
    s.add_argument("-p", "--ports", help="ports, e.g. 22,80,443,8000-8010 (default: built-in set)")
    s.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"connect timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    s.add_argument("-c", "--concurrency", type=int, default=512, help="parallel connections")
    s.add_argument("--no-dns", action="store_true", help="skip reverse DNS lookups")
    s.add_argument("--rtsp", action="store_true", help="probe RTSP services for auth issues")
    s.add_argument("--plan", help="IP plan YAML (for its custom vendor table)")
    s.add_argument("-o", "--output", help="write scan result as JSON")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("rtsp", help="check a single camera / NVR RTSP service")
    r.add_argument("ip")
    r.add_argument("--port", type=int, default=554)
    r.add_argument("--path", default="/")
    r.add_argument("-t", "--timeout", type=float, default=3.0)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rtsp)

    o = sub.add_parser("onvif", help="find ONVIF cameras via WS-Discovery multicast")
    o.add_argument("-t", "--timeout", type=float, default=3.0)
    o.add_argument("-i", "--interface", help="IP of the local interface to send from")
    o.add_argument("--json", action="store_true")
    o.set_defaults(func=cmd_onvif)

    i = sub.add_parser("ipam", help="IP plan validation and audit")
    isub = i.add_subparsers(dest="ipam_command", required=True)
    iv = isub.add_parser("validate", help="check the IP plan for errors")
    iv.add_argument("plan")
    iv.set_defaults(func=cmd_ipam_validate)
    ia = isub.add_parser("audit", help="compare IP plan with a scan result")
    ia.add_argument("plan")
    ia.add_argument("scan", help="JSON file written by 'infrawatch scan -o'")
    ia.set_defaults(func=cmd_ipam_audit)

    h = sub.add_parser("health", help="evaluate Linux/Windows agent reports")
    h.add_argument("paths", nargs="+", help="JSON files or directories")
    h.add_argument("--thresholds", help="YAML file overriding default thresholds")
    h.add_argument("--json", action="store_true")
    h.set_defaults(func=cmd_health)

    rp = sub.add_parser("report", help="generate network documentation (HTML/Markdown)")
    rp.add_argument("--scan", help="scan JSON")
    rp.add_argument("--plan", help="IP plan YAML")
    rp.add_argument("--health", nargs="+", help="agent report files/directories")
    rp.add_argument("--thresholds")
    rp.add_argument("-f", "--format", choices=["html", "md"], default="html")
    rp.add_argument("-o", "--output")
    rp.set_defaults(func=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (PlanError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"UNKNOWN - {exc}", file=sys.stderr)
        return EXIT_UNKNOWN
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
