from infrawatch.classify import classify_host, lookup_vendor, register_vendors
from infrawatch.models import Host


def role(**kw):
    return classify_host(Host(ip="10.0.0.1", **kw))[0]


def test_camera_by_rtsp_port():
    assert role(open_ports=[80, 554]) == "camera"


def test_camera_by_vendor_beats_web_ports():
    assert role(open_ports=[80, 443], vendor="Axis Communications") == "camera"


def test_windows_server():
    r, reasons = classify_host(Host(ip="x", open_ports=[135, 139, 445, 3389]))
    assert r == "windows"
    assert "RDP open" in reasons


def test_linux_by_ssh_banner():
    assert role(open_ports=[22], banners={22: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"}) == "linux"


def test_printer():
    assert role(open_ports=[80, 631, 9100]) == "printer"


def test_web_only_and_unknown():
    assert role(open_ports=[443]) == "web-device"
    assert role(open_ports=[]) == "unknown"


def test_vendor_lookup_and_registration():
    assert lookup_vendor("AC-CC-8E-12-34-56") == "Axis Communications"
    assert lookup_vendor(None) is None
    register_vendors({"44-19-B6": "Hikvision"})
    assert lookup_vendor("44:19:b6:00:00:01") == "Hikvision"
