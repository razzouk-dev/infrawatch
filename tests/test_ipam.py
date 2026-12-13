from pathlib import Path

import pytest

from infrawatch.ipam import PlanError, audit, load_plan, parse_plan, utilization, validate_plan
from infrawatch.models import Host, Severity

EXAMPLE = Path(__file__).parent.parent / "examples" / "ipplan.yaml"


def plan_with(*networks):
    return parse_plan({"site": "t", "networks": list(networks)})


def messages(findings):
    return " | ".join(f.message for f in findings)


def test_example_plan_is_valid():
    plan = load_plan(EXAMPLE)
    assert validate_plan(plan) == []
    assert len(plan.networks) == 4


def test_overlap_and_duplicate_vlan():
    plan = plan_with(
        {"name": "A", "cidr": "10.0.0.0/23", "vlan": 10},
        {"name": "B", "cidr": "10.0.1.0/24", "vlan": 10},
    )
    findings = validate_plan(plan)
    assert "overlaps" in messages(findings)
    assert "VLAN 10 also used" in messages(findings)


def test_gateway_and_dhcp_errors():
    plan = plan_with(
        {
            "name": "A",
            "cidr": "10.0.0.0/24",
            "gateway": "10.0.0.150",
            "dhcp": "10.0.0.100-10.0.0.200",
            "reservations": [
                {"ip": "10.0.0.120", "name": "in-pool"},
                {"ip": "10.0.1.5", "name": "outside"},
            ],
        }
    )
    text = messages(validate_plan(plan))
    assert "gateway 10.0.0.150 inside DHCP pool" in text
    assert "inside DHCP pool - risk" in text
    assert "not inside A" in text


def test_duplicate_reservations():
    plan = plan_with(
        {
            "name": "A",
            "cidr": "10.0.0.0/24",
            "reservations": [
                {"ip": "10.0.0.5", "name": "x", "mac": "aa:bb:cc:dd:ee:ff"},
                {"ip": "10.0.0.5", "name": "y", "mac": "AA-BB-CC-DD-EE-FF"},
            ],
        }
    )
    findings = validate_plan(plan)
    assert any(f.severity == Severity.CRITICAL and "already reserved" in f.message for f in findings)
    assert "MAC aa:bb:cc:dd:ee:ff also used" in messages(findings)


@pytest.mark.parametrize(
    "bad",
    [
        {"networks": [{"name": "A", "cidr": "10.0.0.1/24"}]},  # host bits set
        {"networks": [{"name": "A"}]},
        {"networks": [{"name": "A", "cidr": "10.0.0.0/24", "dhcp": "10.0.0.9-10.0.0.1"}]},
        {"foo": 1},
    ],
)
def test_invalid_plans_raise(bad):
    with pytest.raises(PlanError):
        parse_plan(bad)


def test_audit_finds_rogue_swapped_and_missing():
    plan = load_plan(EXAMPLE)
    hosts = [
        Host(ip="10.10.30.11", mac="ac:cc:8e:00:30:11", role="camera"),  # fine
        Host(ip="10.10.30.12", mac="ac:cc:8e:ff:ff:ff", role="camera"),  # swapped
        Host(ip="10.10.20.77", role="camera"),  # wrong VLAN
        Host(ip="10.10.40.150", role="windows"),  # DHCP client
        Host(ip="10.10.40.50", role="windows"),  # undocumented
        Host(ip="192.168.99.5", role="unknown"),  # no network
    ]
    findings = audit(plan, hosts, scanned=["10.10.30.0/24", "10.10.20.0/24", "10.10.40.0/23"])
    text = messages(findings)
    assert "does not match documented" in text
    assert "camera outside video VLAN" in text
    assert "undocumented static address in Office" in text
    assert "belongs to no documented network" in text
    assert "10.10.40.150" not in " ".join(f.target for f in findings)
    # cam-storage is in a scanned network but was not found
    assert any("cam-storage" in f.target and "not reachable" in f.message for f in findings)
    # management network was not scanned -> its devices are not reported missing
    assert not any("core-sw01" in f.target for f in findings)


def test_utilization():
    plan = load_plan(EXAMPLE)
    office = next(u for u in utilization(plan) if u.network == "Office")
    assert office.usable == 510
    assert office.dhcp_pool == 357  # 10.10.40.100 - 10.10.41.200
    assert office.reserved == 2
