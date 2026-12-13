import asyncio

import pytest

from infrawatch.models import Host
from infrawatch.scanner import (
    PortState,
    expand_targets,
    parse_arp_a,
    parse_ports,
    parse_proc_net_arp,
    probe_port,
    scan_network,
)


@pytest.fixture
async def banner_server():
    """Local TCP server that sends an SSH-like banner."""

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()


async def test_probe_open_port_reads_banner(banner_server):
    state, banner = await probe_port("127.0.0.1", banner_server, timeout=1)
    assert state == PortState.OPEN
    assert banner.startswith("SSH-2.0-OpenSSH")


async def test_probe_closed_port_counts_as_alive():
    # Windows retries a refused SYN for ~2 s before reporting ECONNREFUSED,
    # so the timeout must be longer than that.
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    state, _ = await probe_port("127.0.0.1", port, timeout=5)
    assert state == PortState.CLOSED


async def test_scan_localhost_finds_server(banner_server):
    hosts = await scan_network("127.0.0.1/32", [banner_server], timeout=1, resolve=False)
    assert len(hosts) == 1
    assert hosts[0].open_ports == [banner_server]
    assert "OpenSSH" in hosts[0].banners[banner_server]


def test_expand_cidr_excludes_network_and_broadcast():
    ips = expand_targets("192.168.1.0/30")
    assert ips == ["192.168.1.1", "192.168.1.2"]


def test_expand_range_and_single():
    assert expand_targets("10.0.0.254-10.0.1.1") == ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]
    assert expand_targets("10.1.2.3") == ["10.1.2.3"]


def test_expand_rejects_huge_networks():
    with pytest.raises(ValueError):
        expand_targets("10.0.0.0/8")
    with pytest.raises(ValueError):
        expand_targets("10.0.0.9-10.0.0.1")


def test_parse_ports():
    assert parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        parse_ports("0")


def test_parse_proc_net_arp():
    text = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "10.10.30.11      0x1         0x2         ac:cc:8e:00:30:11     *        eth0\n"
        "10.10.30.99      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    assert parse_proc_net_arp(text) == {"10.10.30.11": "ac:cc:8e:00:30:11"}


def test_parse_windows_arp():
    text = (
        "Interface: 10.10.40.50 --- 0xb\n"
        "  Internet Address      Physical Address      Type\n"
        "  10.10.40.1            00-11-22-33-44-55     dynamic\n"
        "  10.10.40.255          ff-ff-ff-ff-ff-ff     static\n"
    )
    assert parse_arp_a(text) == {"10.10.40.1": "00:11:22:33:44:55"}


def test_host_roundtrip():
    h = Host(ip="1.2.3.4", open_ports=[22], banners={22: "SSH"})
    assert Host.from_dict(h.to_dict()) == h
