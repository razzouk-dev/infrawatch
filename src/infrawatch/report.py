"""Network documentation report in Markdown or self-contained HTML."""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .ipam import IPPlan, Utilization
from .models import Finding, Host, Severity


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-int(f.severity), f.source, f.target))


def _summary(hosts: list[Host], findings: list[Finding]) -> dict[str, Any]:
    sev = Counter(f.severity.label for f in findings)
    return {
        "hosts": len(hosts),
        "roles": Counter(h.role for h in hosts),
        "critical": sev.get("critical", 0),
        "warning": sev.get("warning", 0),
        "info": sev.get("info", 0),
    }


def _host_row(h: Host, plan: IPPlan | None) -> list[str]:
    res = plan.reservation_for(h.ip) if plan else None
    net = plan.network_for(h.ip) if plan else None
    return [
        h.ip,
        h.hostname or (res.name if res else ""),
        h.mac or "",
        h.vendor or "",
        h.role,
        ", ".join(map(str, h.open_ports)),
        net.name if net else "",
    ]


HOST_HEADERS = ["IP", "Name", "MAC", "Vendor", "Role", "Open ports", "Network"]
UTIL_HEADERS = ["Network", "CIDR", "Usable", "Reserved", "DHCP pool", "Discovered", "Planned %"]


def _util_row(u: Utilization) -> list[str]:
    return [
        u.network,
        u.cidr,
        str(u.usable),
        str(u.reserved),
        str(u.dhcp_pool),
        str(u.discovered),
        f"{u.percent}%",
    ]


def render_markdown(
    hosts: list[Host],
    findings: list[Finding],
    plan: IPPlan | None = None,
    util: list[Utilization] | None = None,
    generated: datetime | None = None,
) -> str:
    generated = generated or datetime.now(timezone.utc)
    s = _summary(hosts, findings)

    def table(headers: list[str], rows: list[list[str]]) -> str:
        esc = [[c.replace("|", "\\|") for c in r] for r in rows]
        lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
        lines += ["| " + " | ".join(r) + " |" for r in esc]
        return "\n".join(lines)

    out = [
        f"# Network report - {plan.site if plan else 'infrawatch'}",
        "",
        f"Generated {generated:%Y-%m-%d %H:%M} UTC by infrawatch.",
        "",
        "## Summary",
        "",
        f"- Hosts discovered: **{s['hosts']}** "
        + "("
        + ", ".join(f"{r}: {n}" for r, n in s["roles"].most_common())
        + ")",
        f"- Findings: **{s['critical']} critical**, {s['warning']} warning, {s['info']} info",
        "",
    ]
    if util:
        out += ["## IP plan utilization", "", table(UTIL_HEADERS, [_util_row(u) for u in util]), ""]
    out += ["## Findings", ""]
    if findings:
        out.append(
            table(
                ["Severity", "Source", "Target", "Message"],
                [[f.severity.label.upper(), f.source, f.target, f.message] for f in _sorted(findings)],
            )
        )
    else:
        out.append("No findings.")
    out += ["", "## Hosts", "", table(HOST_HEADERS, [_host_row(h, plan) for h in hosts]), ""]
    return "\n".join(out)


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#667085;--line:#e4e7ec;
--crit:#c4320a;--warn:#b54708;--info:#175cd3;--ok:#067647}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
background:var(--bg);color:var(--ink)}main{max-width:1200px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));
gap:12px;margin-top:20px}.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:14px 16px}.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.tile.crit b{color:var(--crit)}.tile.warn b{color:var(--warn)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:10px;overflow:hidden}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);
vertical-align:top}th{background:#f9fafb;font-weight:600;font-size:12px;text-transform:uppercase;
letter-spacing:.03em;color:var(--muted)}tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums}code{font-size:12px}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600}
.sev.critical{background:#fef3f2;color:var(--crit)}.sev.warning{background:#fffaeb;color:var(--warn)}
.sev.info{background:#eff8ff;color:var(--info)}
.bar{height:6px;background:var(--line);border-radius:3px;min-width:80px}
.bar i{display:block;height:100%;border-radius:3px;background:var(--ok)}
.bar i.hi{background:var(--warn)}.bar i.full{background:var(--crit)}
footer{margin-top:40px;color:var(--muted);font-size:12px}
"""


def render_html(
    hosts: list[Host],
    findings: list[Finding],
    plan: IPPlan | None = None,
    util: list[Utilization] | None = None,
    generated: datetime | None = None,
) -> str:
    generated = generated or datetime.now(timezone.utc)
    e = html.escape
    s = _summary(hosts, findings)
    title = f"Network report - {plan.site if plan else 'infrawatch'}"

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>",
        f"<h1>{e(title)}</h1><div class='muted'>Generated {generated:%Y-%m-%d %H:%M} UTC</div>",
        "<div class='tiles'>",
        f"<div class='tile'><span class='muted'>Hosts</span><b>{s['hosts']}</b></div>",
        f"<div class='tile crit'><span class='muted'>Critical</span><b>{s['critical']}</b></div>",
        f"<div class='tile warn'><span class='muted'>Warnings</span><b>{s['warning']}</b></div>",
        f"<div class='tile'><span class='muted'>Cameras</span><b>{s['roles'].get('camera', 0)}</b></div>",
        "</div>",
    ]

    if util:
        parts.append("<h2>IP plan utilization</h2><table><tr>")
        parts += [f"<th>{e(h)}</th>" for h in UTIL_HEADERS] + ["</tr>"]
        for u in util:
            cls = "full" if u.percent >= 90 else "hi" if u.percent >= 75 else ""
            parts.append(
                f"<tr><td>{e(u.network)}</td><td><code>{e(u.cidr)}</code></td>"
                f"<td class='num'>{u.usable}</td><td class='num'>{u.reserved}</td>"
                f"<td class='num'>{u.dhcp_pool}</td><td class='num'>{u.discovered}</td>"
                f"<td><div class='bar'><i class='{cls}' style='width:{min(u.percent, 100)}%'></i>"
                f"</div>{u.percent}%</td></tr>"
            )
        parts.append("</table>")

    parts.append("<h2>Findings</h2>")
    if findings:
        parts.append("<table><tr><th>Severity</th><th>Source</th><th>Target</th><th>Message</th></tr>")
        for f in _sorted(findings):
            parts.append(
                f"<tr><td><span class='sev {f.severity.label}'>{f.severity.label}</span></td>"
                f"<td>{e(f.source)}</td><td>{e(f.target)}</td><td>{e(f.message)}</td></tr>"
            )
        parts.append("</table>")
    else:
        parts.append("<p>No findings.</p>")

    parts.append("<h2>Hosts</h2><table><tr>")
    parts += [f"<th>{e(h)}</th>" for h in HOST_HEADERS] + ["</tr>"]
    for h in hosts:
        row = _host_row(h, plan)
        title_attr = e("; ".join(h.role_reasons))
        cells = [f"<td><code>{e(row[0])}</code></td>"] + [f"<td>{e(c)}</td>" for c in row[1:4]]
        cells.append(f"<td title='{title_attr}'>{e(row[4])}</td>")
        cells += [f"<td>{e(c)}</td>" for c in row[5:]]
        parts.append("<tr>" + "".join(cells) + "</tr>")
    parts.append("</table>")
    parts.append("<footer>infrawatch - hover a role to see why it was assigned.</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts)


def exit_code(findings: list[Finding]) -> int:
    """Nagios/Icinga-style exit code: 0 OK, 1 WARNING, 2 CRITICAL."""
    return int(max((f.severity for f in findings), default=Severity.OK))
