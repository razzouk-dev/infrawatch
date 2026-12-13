import subprocess
import sys
from pathlib import Path

import pytest

from infrawatch.cli import main

ROOT = Path(__file__).parent.parent
PLAN = ROOT / "examples" / "ipplan.yaml"


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    subprocess.run([sys.executable, str(ROOT / "examples" / "generate_demo.py")], check=True)
    return ROOT / "examples" / "demo", out


def test_validate_ok():
    assert main(["ipam", "validate", str(PLAN)]) == 0


def test_audit_returns_critical(demo):
    src, _ = demo
    assert main(["ipam", "audit", str(PLAN), str(src / "scan.json")]) == 2


def test_report_html_and_markdown(demo):
    src, out = demo
    html = out / "r.html"
    md = out / "r.md"
    args = ["--plan", str(PLAN), "--scan", str(src / "scan.json"), "--health", str(src / "health")]
    assert main(["report", *args, "-o", str(html)]) == 2
    assert main(["report", *args, "-f", "md", "-o", str(md)]) == 2
    text = html.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in text and "camera outside video VLAN" in text
    assert "<script" not in text  # escaped, self-contained, no JS needed
    assert "| CRITICAL |" in md.read_text(encoding="utf-8")


def test_bad_input_returns_unknown(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("networks:\n  - name: x\n    cidr: 300.0.0.0/24\n")
    assert main(["ipam", "validate", str(bad)]) == 3
    assert main(["ipam", "validate", str(tmp_path / "missing.yaml")]) == 3
