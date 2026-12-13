import json
from datetime import datetime, timezone

import pytest

from infrawatch.health import Thresholds, evaluate_report, load_reports
from infrawatch.models import Severity

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)


def report(**kw):
    base = {"hostname": "srv01", "collected_at": "2026-12-13T11:30:00Z"}
    base.update(kw)
    return base


def sev(findings, text):
    return next(f.severity for f in findings if text in f.message)


def test_healthy_host_has_no_findings():
    r = report(
        disks=[{"mount": "/", "used_percent": 40}],
        memory={"used_percent": 50},
        services=[{"name": "sshd", "state": "running"}],
        pending_updates=0,
        failed_logins_24h=0,
        errors_24h=0,
        uptime_seconds=3600,
    )
    assert evaluate_report(r, now=NOW) == []


def test_disk_thresholds():
    f = evaluate_report(
        report(disks=[{"mount": "C:", "used_percent": 85}, {"mount": "D:", "used_percent": 95}]), now=NOW
    )
    assert sev(f, "disk C:") == Severity.WARNING
    assert sev(f, "disk D:") == Severity.CRITICAL


def test_stale_report_is_critical():
    f = evaluate_report(report(collected_at="2026-12-10T12:00:00Z"), now=NOW)
    assert sev(f, "old") == Severity.CRITICAL


def test_stopped_service_and_bruteforce():
    f = evaluate_report(
        report(services=[{"name": "Spooler", "state": "stopped"}], failed_logins_24h=500), now=NOW
    )
    assert sev(f, "Spooler") == Severity.CRITICAL
    assert sev(f, "brute force") == Severity.CRITICAL


def test_unknown_values_are_ignored():
    # agents report -1 when a check could not run (missing permissions)
    f = evaluate_report(report(pending_updates=-1, failed_logins_24h=-1, errors_24h=-1), now=NOW)
    assert f == []


def test_custom_thresholds(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("disk_warning: 50\ndisk_critical: 60\n")
    t = Thresholds.load(p)
    f = evaluate_report(report(disks=[{"mount": "/", "used_percent": 55}]), t, now=NOW)
    assert sev(f, "disk") == Severity.WARNING
    p.write_text("disk_warnin: 50\n")
    with pytest.raises(ValueError):
        Thresholds.load(p)


def test_load_reports_handles_bom(tmp_path):
    (tmp_path / "a.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(report()).encode())
    (tmp_path / "b.json").write_text(json.dumps(report(hostname="srv02")))
    reports = load_reports([tmp_path])
    assert [r["hostname"] for r in reports] == ["srv01", "srv02"]
