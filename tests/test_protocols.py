import struct

import pytest

from flensburg.protocols import classify, printable, redact


def client_hello(sni=b"example.org", alpn=b"h2"):
    sni_ext = struct.pack("!HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    alpn_list = bytes([len(alpn)]) + alpn
    alpn_ext = struct.pack("!HHH", 16, len(alpn_list) + 2, len(alpn_list)) + alpn_list
    extensions = sni_ext + alpn_ext
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01"
            + b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tns(connect):
    body = b"\x01\x36\x01\x2c\x00\x00\x20\x00\x7f\xff" + b"\x00" * 16 + connect
    return struct.pack("!HHBBH", 8 + len(body), 0, 1, 0, 0) + body


def iscsi(text):
    return (b"\x43\x87\x00\x00\x00" + len(text).to_bytes(3, "big")).ljust(48, b"\x00") + text


@pytest.mark.parametrize(
    ("data", "protocol"),
    [
        (b"", "empty"),
        (b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n", "http"),
        (b"SSH-2.0-Go\r\n", "ssh"),
        (b"\x00\x00\x00\x85\xffSMBr\x00", "smb"),
        (b"\x00\x00\x00\x85\xfeSMB@\x00", "smb"),
        (b"CNXN\x00\x00\x00\x01", "adb"),
        (b"\x03\x00\x00\x13\x0e\xe0\x00\x00Cookie: mstshash=a", "rdp"),
        (b"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc1\x02\x01\x00", "tpkt"),
        (b"\x05\x64\x05\xc9\x01\x00", "dnp3"),
        (b"*1\r\n$4\r\nINFO\r\n", "redis"),
        (b"PING\r\n", "redis"),
        (b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x3c", "mqtt"),
        (b"OPTIONS sip:100@x SIP/2.0\r\n", "sip"),
        (b"\x00\x00\x00\x08\x04\xd2\x16\x2f", "postgres"),
        (b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01", "modbus"),
        (b"\x41\x00\x00\x00" + b"\x00" * 8 + struct.pack("<i", 2013) + b"\x00" * 8, "mongodb"),
        (b"\x65\x00\x04\x00" + b"\x00" * 24, "enip"),
        (b"\x05\x01\x00", "socks"),
        (b"\x04\x01\x00\x50\x7f\x00\x00\x01", "socks"),
        (b"\x12\x01\x00\x2f\x00\x00\x00\x00abcd", "mssql"),
        (b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00", "ldap"),
        (b"\x17\x16\x03\x01\x00\x50\x01\x00\x00\x4c\x03\x03" + b"\x00" * 40, "tls"),
        (b"o" + struct.pack(">Q", 40) + b'{"version":"0.72.0","privilege_key":"k"}', "frp"),
        (tns(b"(DESCRIPTION=(CONNECT_DATA=(COMMAND=version)))"), "tns"),
        (iscsi(b"InitiatorName=iqn.2003-01.com.example:1\x00SessionType=Discovery\x00"), "iscsi"),
        (b"\xde\xad\xbe\xef", "unknown"),
    ],
)
def test_classify(data, protocol):
    assert classify(data)[0] == protocol


def test_frp_login_is_not_enip():
    # frp's login opens with 'o' (0x6f), which the lenient ENIP check used to read as command
    # 111; the status-word guard now keeps them apart.
    frp = b"o" + struct.pack(">Q", 60) + b'{"run_id":"r","privilege_key":"k","pool_count":1}'
    assert classify(frp)[0] == "frp"


def test_tls_with_leading_byte_is_flagged():
    _, fields = classify(b"\x17" + client_hello())
    assert fields.get("leading_byte") == 0x17 and fields.get("sni") == "example.org"


def test_http_fields():
    _, fields = classify(b"POST /cgi-bin/x HTTP/1.0\r\nUser-Agent: zgrab\r\nHost: 1.2.3.4\r\n\r\n")
    assert fields == {"method": "POST", "path": "/cgi-bin/x", "version": "HTTP/1.0",
                      "host": "1.2.3.4", "user_agent": "zgrab",
                      "headers": ["User-Agent", "Host"]}


def test_http_header_names_are_bounded():
    many = b"".join(b"X-%d: y\r\n" % i for i in range(60))
    long = b"Z" * 100 + b": y\r\n"
    _, fields = classify(b"GET / HTTP/1.1\r\n" + long + many + b"\r\n")
    assert len(fields["headers"]) == 32 and len(fields["headers"][0]) == 40


def test_tls_sni_and_alpn():
    protocol, fields = classify(client_hello())
    assert protocol == "tls"
    assert fields["sni"] == "example.org" and fields["alpn"] == "h2"


@pytest.mark.parametrize("cut", [6, 20, 50, 80])
def test_truncated_client_hello_is_safe(cut):
    protocol, _ = classify(client_hello()[:cut])
    assert protocol == "tls"


def test_hostile_fields_are_bounded_and_escaped():
    data = b"GET /" + b"A" * 5000 + b"\x00\x1b[31m HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n"
    _, fields = classify(data)
    assert len(fields["path"]) <= 256 * 4
    assert "\x1b" not in printable(data) and "\\x1b" in printable(data[5000:])


def test_printable():
    assert printable(b"ab\\c\x00\xff\r\n") == "ab\\\\c\\x00\\xff\r\n"
    assert len(printable(b"x" * 1000)) == 256


def test_redact_http():
    data = (b"GET / HTTP/1.1\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n"
            b"Cookie: s=1\r\nHost: x\r\n\r\n")
    cleaned, changed = redact("http", data)
    assert changed and b"YWRt" not in cleaned and b"s=1" not in cleaned
    assert b"Authorization: [redacted]" in cleaned and b"Host: x" in cleaned


def test_redact_redis():
    cleaned, changed = redact("redis", b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n")
    assert changed and b"secret" not in cleaned
    cleaned, changed = redact("redis", b"AUTH hunter2\r\n")
    assert changed and b"hunter2" not in cleaned


def test_redact_mqtt():
    payload = b"\x00\x02id" + b"\x00\x04user" + b"\x00\x04pass"
    var_header = b"\x00\x04MQTT\x04\xc2\x00\x3c"
    packet = b"\x10" + bytes([len(var_header) + len(payload)]) + var_header + payload
    cleaned, changed = redact("mqtt", packet)
    assert changed and b"user" not in cleaned and b"pass" not in cleaned
    no_creds = packet.replace(b"\xc2", b"\x02")
    assert redact("mqtt", no_creds) == (no_creds, False)


def test_redact_leaves_other_protocols():
    assert redact("smb", b"\x00abc") == (b"\x00abc", False)


def test_tns_and_iscsi_fields():
    _, f = classify(tns(b"(DESCRIPTION=(ADDRESS=(HOST=192.0.2.1)(PORT=1521))(CONNECT_DATA="
                        b"(SERVICE_NAME=orcl)(CID=(PROGRAM=probe)(HOST=scanbox)(USER=joe))))"))
    assert (f["tns_service_name"], f["tns_program"]) == ("orcl", "probe")
    assert f["tns_host"] == "scanbox"  # the client's, not the address it dialled
    _, f = classify(iscsi(b"InitiatorName=iqn.2003-01.com.example:1\x00SessionType=Discovery\x00"))
    assert f == {"message": "login", "initiator": "iqn.2003-01.com.example:1",
                 "session_type": "Discovery"}


@pytest.mark.parametrize("cut", range(1, 60, 7))
def test_truncated_tns_and_iscsi_are_safe(cut):
    classify(tns(b"(DESCRIPTION=(CONNECT_DATA=(SID=x)))")[:cut])
    classify(iscsi(b"InitiatorName=iqn.x\x00")[:cut])
