from infrawatch.onvif import build_probe, parse_probe_match

PROBE_MATCH = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
 <SOAP-ENV:Body>
  <d:ProbeMatches>
   <d:ProbeMatch>
    <wsa:EndpointReference><wsa:Address>urn:uuid:1234-5678</wsa:Address></wsa:EndpointReference>
    <d:Types>dn:NetworkVideoTransmitter</d:Types>
    <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/AXIS%20P3265
      onvif://www.onvif.org/hardware/P3265-LVE onvif://www.onvif.org/location/</d:Scopes>
    <d:XAddrs>http://10.10.30.11/onvif/device_service</d:XAddrs>
   </d:ProbeMatch>
  </d:ProbeMatches>
 </SOAP-ENV:Body>
</SOAP-ENV:Envelope>"""


def test_parse_probe_match():
    dev = parse_probe_match(PROBE_MATCH, "10.10.30.250")
    assert dev is not None
    assert dev.ip == "10.10.30.11"  # taken from XAddrs, not the UDP sender
    assert dev.name == "AXIS P3265"
    assert dev.hardware == "P3265-LVE"
    assert dev.endpoint == "urn:uuid:1234-5678"


def test_parse_ignores_garbage_and_probes():
    assert parse_probe_match(b"not xml", "1.2.3.4") is None
    assert parse_probe_match(build_probe("x"), "1.2.3.4") is None


def test_build_probe_contains_message_id():
    assert b"uuid:abc" in build_probe("abc")
