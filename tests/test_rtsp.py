import asyncio

import pytest

from infrawatch.models import Severity
from infrawatch.rtsp import auth_scheme, evaluate_rtsp, parse_response, probe_rtsp


def make_server(describe_reply: bytes):
    """Minimal fake RTSP camera: answers OPTIONS and DESCRIBE."""

    async def handle(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        cseq = [h for h in request.split(b"\r\n") if h.lower().startswith(b"cseq")][0]
        if request.startswith(b"OPTIONS"):
            writer.write(
                b"RTSP/1.0 200 OK\r\n" + cseq + b"\r\n"
                b"Server: FakeCam/1.0\r\n"
                b"Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"
            )
        else:
            writer.write(describe_reply.replace(b"{CSEQ}", cseq))
        await writer.drain()
        writer.close()

    return asyncio.start_server(handle, "127.0.0.1", 0)


@pytest.mark.parametrize(
    "reply, expected_auth",
    [
        (b"RTSP/1.0 200 OK\r\n{CSEQ}\r\nContent-Type: application/sdp\r\n\r\n", "none"),
        (b'RTSP/1.0 401 Unauthorized\r\n{CSEQ}\r\nWWW-Authenticate: Basic realm="cam"\r\n\r\n', "basic"),
        (
            b"RTSP/1.0 401 Unauthorized\r\n{CSEQ}\r\n"
            b'WWW-Authenticate: Digest realm="cam", nonce="abc"\r\n\r\n',
            "digest",
        ),
    ],
)
async def test_probe_detects_auth(reply, expected_auth):
    server = await make_server(reply)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await probe_rtsp("127.0.0.1", port, timeout=2)
    finally:
        server.close()
        await server.wait_closed()
    assert result.reachable
    assert result.server == "FakeCam/1.0"
    assert "DESCRIBE" in result.methods
    assert result.auth == expected_auth


async def test_probe_unreachable_does_not_raise():
    result = await probe_rtsp("127.0.0.1", 1, timeout=0.5)
    assert not result.reachable
    assert result.error


def test_evaluate_severities():
    base = {"ip": "10.0.0.5", "port": 554, "reachable": True, "server": None}
    assert evaluate_rtsp({**base, "auth": "none"})[0].severity == Severity.CRITICAL
    assert evaluate_rtsp({**base, "auth": "basic"})[0].severity == Severity.WARNING
    assert evaluate_rtsp({**base, "auth": "digest"}) == []
    assert evaluate_rtsp({**base, "reachable": False, "auth": "none"}) == []


def test_parse_response_joins_repeated_headers():
    raw = (
        b"RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\n"
        b'WWW-Authenticate: Digest realm="x"\r\nWWW-Authenticate: Basic realm="x"\r\n\r\n'
    )
    resp = parse_response(raw)
    assert resp.status == 401
    assert auth_scheme(resp.headers["www-authenticate"]) == "basic+digest"


def test_parse_response_rejects_http():
    with pytest.raises(ValueError):
        parse_response(b"HTTP/1.1 200 OK\r\n\r\n")
