import base64
import contextlib
import json
import ssl
import struct

from test_console_v2 import make_web, rec

from flensburg.console.correlate import Correlator
from flensburg.console.dissect import client_hello, dissect, hops, is_grease, ja4, source_port_habit


def b64(data):
    return {"data_b64": base64.b64encode(data).decode()}


def real_client_hello(server_name="example.org", alpn=("h2", "http/1.1")):
    ctx = ssl.create_default_context()
    if server_name is None:
        ctx.check_hostname = False
    ctx.set_alpn_protocols(list(alpn))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=server_name)
    with contextlib.suppress(ssl.SSLWantReadError):
        obj.do_handshake()
    return outgoing.read()


def test_ja4_matches_the_specification_examples():
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013,
               0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    extensions = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D, 0x0005,
                  0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    hello = {"legacy_version": 0x0303, "ciphers": [0x0A0A, *ciphers],
             "extensions": [0x1A1A, *extensions], "sni": "x", "alpn": [b"h2"],
             "versions": [0x2A2A, 0x0304, 0x0303], "sigalgs": sigalgs, "groups": []}
    assert ja4(hello) == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert ja4({**hello, "sigalgs": []}).endswith("_6d807ffa2a79")
    assert ja4({**hello, "alpn": [b"http/1.1"]})[:10] == "t13d1516h1"
    assert ja4({**hello, "alpn": [bytes([0x30, 0xAB])]})[8:10] == "3b"
    assert is_grease(0x0A0A) and is_grease(0xFAFA) and not is_grease(0x0A0B)


def test_tls_from_a_real_client_hello():
    out = dissect(b64(real_client_hello()))
    assert out["id"] == "tls" and out["ja4"].startswith("t13d")
    fields = dict(out["fields"])
    assert fields["server name (SNI)"] == "example.org" and fields["ALPN"] == "h2, http/1.1"
    bare = dissect(b64(real_client_hello(server_name=None, alpn=("http/1.1",))))
    assert bare["ja4"][3] == "i" and bare["ja4"][8:10] == "h1" and "scanners" in bare["hint"]
    assert client_hello(b"\x16\x03\x01\x00") is None
    dissect(b64(real_client_hello()[:60]))  # truncated: no exception


def test_rdp_smb_mqtt_redis_docker_ssh():
    cookie = b"Cookie: mstshash=Administr\r\n"
    neg = b"\x01\x00\x08\x00" + struct.pack("<I", 0)
    x224 = bytes([len(cookie) + len(neg) + 6, 0xE0, 0, 0, 0, 0, 0]) + cookie + neg
    rdp = dissect(b64(bytes([3, 0]) + struct.pack(">H", len(x224) + 4) + x224))
    assert rdp["id"] == "rdp" and rdp["cookie"] == "Administr"
    assert dict(rdp["fields"])["security asked"] == "standard RDP"

    dialects = b"".join(b"\x02" + d + b"\x00" for d in (b"PC NETWORK PROGRAM 1.0",
                                                         b"LANMAN1.0", b"NT LM 0.12"))
    smb1 = b"\xffSMB\x72" + b"\x00" * 27 + b"\x00" + struct.pack("<H", len(dialects)) + dialects
    out = dissect(b64(b"\x00" + len(smb1).to_bytes(3, "big") + smb1))
    assert out["protocol"] == "SMB1 negotiate" and "EternalBlue" in out["hint"]
    assert "NT LM 0.12" in out["fields"][0][1]

    header = b"\xfeSMB" + b"\x00" * 8 + b"\x00\x00" + b"\x00" * 50
    neg2 = struct.pack("<HH", 36, 2) + b"\x00" * 32 + struct.pack("<HH", 0x0202, 0x0210)
    smb2 = header + neg2
    out = dissect(b64(b"\x00" + len(smb2).to_bytes(3, "big") + smb2))
    assert out["fields"] == [["dialects", "2.0.2, 2.1"]] and "3.1.1" in out["hint"]

    def s(x):
        return struct.pack(">H", len(x)) + x
    body = s(b"MQTT") + bytes([4, 0xC2]) + struct.pack(">H", 60) + s(b"bot1") + s(b"admin") + \
        s(b"public")
    mqtt = dissect(b64(bytes([0x10, len(body)]) + body))
    assert mqtt["user"] == "admin" and mqtt["password"] == "public"
    assert dict(mqtt["fields"])["client id"] == "bot1"

    redis = dissect(b64(b"*3\r\n$7\r\nSLAVEOF\r\n$9\r\n192.0.2.1\r\n$4\r\n8886\r\n"))
    assert redis["id"] == "redis" and "Replication" in redis["hint"]
    assert "Only looks" in dissect(b64(b"INFO\r\n"))["hint"]

    create = (b"POST /v1.41/containers/create HTTP/1.1\r\nHost: x\r\n\r\n"
              + json.dumps({"Image": "alpine", "Cmd": ["sh", "-c", "wget x"],
                            "HostConfig": {"Binds": ["/:/mnt"]}}).encode())
    docker = dissect(b64(create), 2375)
    assert docker["id"] == "docker" and "host's root" in docker["hint"]
    assert dissect(b64(b"GET /version HTTP/1.1\r\n\r\n"), 80) is None
    assert dissect(b64(b"GET /version HTTP/1.1\r\n\r\n"), 2375)["id"] == "docker"

    assert dissect(b64(b"SSH-2.0-Go\r\n"))["fields"] == [["version", "SSH-2.0-Go"]]
    assert dissect(b64(b"\x00\x01garbage")) is None and dissect({}) is None


def test_hops_and_source_ports():
    assert hops(52) == (64, 12) and hops(240) == (255, 15) and hops(0) is None
    assert source_port_habit([60000] * 6)["habit"] == "fixed"
    in_order = [40000, 40001, 40002, 40004, 40005, 40006]
    assert source_port_habit(in_order, kernel=True)["habit"] == "sequential"
    assert source_port_habit([33000, 51000, 41000, 35000, 59000, 44000])["habit"] == "linux"
    assert source_port_habit([1200, 64000, 30000, 9000, 50000, 61000])["habit"] == "random"
    assert source_port_habit([1, 2]) is None


def test_enrichment_and_patterns(tmp_path):
    hub, _ = make_web(tmp_path)
    r = rec(1, port=443, kind="payload")
    r["detail"] = {"protocol": "tls", **b64(real_client_hello())}
    hub.publish("vps", r)
    m = rec(2, port=1883, kind="payload")
    body = (struct.pack(">H", 4) + b"MQTT" + bytes([4, 0xC2]) + struct.pack(">H", 60)
            + struct.pack(">H", 1) + b"x" + struct.pack(">H", 4) + b"root"
            + struct.pack(">H", 4) + b"toor")
    m["detail"] = b64(bytes([0x10, len(body)]) + body)
    hub.publish("vps", m)
    s = rec(3, port=23, kind="syn")
    s["detail"] = {"ttl": 50, "window": 29200}
    hub.publish("vps", s)
    tls, mq, syn = (json.loads(x) for x in list(hub.buffer)[-3:])
    assert tls["dx"]["ja4"].startswith("t13d") and "user" not in tls["dx"]
    assert mq["cr"] == [["mqtt", "root", "toor"]] and "password" not in mq["dx"]
    assert syn["hop"] == 14
    c = Correlator(86400)
    for e in (tls, mq, syn):
        c.observe(e)
    assert c.list_patterns("tls", 0, min_sources=1)[0]["label"].startswith("JA4 t13d")
    assert c.profile(tls["ip"])["hops"] == [[14, 1]]


def test_curiosities():
    c = Correlator(86400)
    now = 1_800_000_000.0
    for n, ip in enumerate(("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")):
        c.observe({"id": n, "ip": ip, "k": "payload", "t": now - 100, "dp": 80,
                   "d": {"protocol": "unknown", "text": "common"}}, now)
    c.observe({"id": 9, "ip": "192.0.2.9", "k": "payload", "t": now - 50, "dp": 9999,
               "d": {"protocol": "unknown", "text": "odd"}}, now)
    rows = c.curiosities(3600, lambda pid: None, None, now=now)
    assert [r["ips"] for r in rows] == [["192.0.2.9"]]
    # Known to the long memory from before the window: not new.
    rows = c.curiosities(3600, lambda pid: now - 86400 * 3, None, now=now)
    assert rows == []
