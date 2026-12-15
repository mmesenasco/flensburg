"""Backscatter, MISP warninglists, ATT&CK techniques, MISP sightings, bot variants."""

import asyncio
import base64
import json
import struct

from test_console_v2 import make_web, rec

from flensburg.console import attack
from flensburg.console.alerts import Alerts
from flensburg.console.backscatter import classify, sentence
from flensburg.console.config import AlertConfig, MispConfig
from flensburg.console.correlate import Correlator
from flensburg.console.misp import MispSightings
from flensburg.console.shellcluster import ShellClusters, jaccard, shingles
from flensburg.console.warninglists import WarningLists, parse_list

T = 1_800_000_000.0
DNS_ANSWER = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + b"\x00" * 20
DNS_QUERY = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x00" * 20


def b64(data):
    return base64.b64encode(data).decode()


# -- backscatter ----------------------------------------------------------------------------

def test_reflection_scan_and_spoofed():
    bs = classify("udp", 53, 41234, {"bytes_b64": b64(DNS_ANSWER), "length": 512})
    assert bs["type"] == "reflection" and bs["service"] == "dns" and bs["sure"]
    assert "reflector" in sentence(bs, "192.0.2.53")
    assert classify("udp", 51000, 53, {"bytes_b64": b64(DNS_QUERY)})["type"] == "scan"
    ntp = classify("udp", 123, 50000, {"bytes_b64": b64(b"\x24" + b"\x00" * 47)})
    assert ntp["type"] == "reflection" and ntp["service"] == "ntp"
    mem = classify("udp", 11211, 40000, {"bytes_b64": b64(b"\x00" * 8 + b"STAT pid 1\r\n")})
    assert mem["type"] == "reflection"
    ssdp_scan = classify("udp", 40000, 1900, {"bytes_b64": b64(b"M-SEARCH * HTTP/1.1\r\n")})
    assert ssdp_scan["type"] == "scan" and ssdp_scan["service"] == "ssdp"
    icmp = classify("icmp", None, None, {"name": "unreachable", "type": 3, "code": 3,
                                         "quoted": {"proto": "tcp", "src": "203.0.113.10",
                                                    "dst": "192.0.2.77", "dst_port": 443}})
    assert icmp["type"] == "spoofed" and icmp["victim"] == "192.0.2.77"
    assert classify("icmp", None, None, {"name": "echo request", "type": 8})["type"] == "ping"


def test_hub_tags_backscatter(tmp_path):
    hub, _ = make_web(tmp_path)
    r = rec(1, ip="192.0.2.53", port=41234, kind="udp")
    r["src_port"], r["proto"] = 53, "udp"
    r["detail"] = {"length": 512, "bytes_b64": b64(DNS_ANSWER)}
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["bs"]["type"] == "reflection" and "activity:reflection" in e["tg"]
    assert e["att"] == ["T1498.002"] and "backscatter:reflection" in e["why"]
    assert e["x"].startswith("dns response")


def test_backscatter_alert():
    a = Alerts(AlertConfig(warmup_min=0, backscatter_min_sources=3), 86400)
    out = []
    for i in range(5):
        e = {"t": T + i, "ip": f"192.0.2.{i}", "k": "udp", "dp": 40000 + i,
             "bs": {"type": "reflection", "service": "dns", "name": "DNS"}}
        out += a.observe(e, T + i)
    found = [x for x in out if x["type"] == "backscatter"]
    assert len(found) == 1 and "Reflection attack" in found[0]["title"]


# -- MISP warninglists ----------------------------------------------------------------------

def test_warninglists_match(tmp_path):
    wl = WarningLists(tmp_path)
    doc = {"name": "x", "type": "cidr", "description": "resolvers", "list": ["8.8.8.0/24"]}
    wl._load("public-dns-v4", json.dumps(doc).encode())
    wl._load("censys-scanning", json.dumps({**doc, "list": ["198.51.100.0/24"]}).encode())
    wl._load("vpn-ipv6", json.dumps({**doc, "list": ["2001:db8::/32"]}).encode())
    wl._rebuild()
    assert wl.match("8.8.8.8") == {"resolver": "public-dns-v4"}
    assert wl.match("198.51.100.9") == {"scanner": "censys"}
    assert wl.match("2001:db8::1") == {"vpn": "vpn-ipv6"}
    assert wl.match("192.0.2.1") == {}
    assert wl.status()["lists"] == 3
    try:
        parse_list(json.dumps({"type": "hostname", "list": ["a.example"]}).encode())
    except ValueError:
        pass
    else:
        raise AssertionError("hostname lists are not address lists")


def test_hub_uses_warninglists(tmp_path):
    hub, _ = make_web(tmp_path)
    wl = WarningLists(tmp_path)
    wl._load("public-dns-v4", json.dumps({"type": "cidr", "list": ["192.0.2.0/24"]}).encode())
    wl._load("censys-scanning", json.dumps({"type": "cidr",
                                             "list": ["198.51.100.0/24"]}).encode())
    wl._rebuild()
    hub.warninglists = wl
    hub.publish("vps", rec(1, ip="192.0.2.8"))
    e = json.loads(hub.buffer[-1])
    assert e["mw"] == {"resolver": "public-dns-v4"} and "network:resolver" in e["tg"]
    assert "wl" not in e and e.get("iv", 0) < 3  # a warninglist is not the watchlist
    hub.publish("vps", rec(2, ip="198.51.100.20"))
    assert json.loads(hub.buffer[-1])["rs"] == "censys"


# -- ATT&CK ---------------------------------------------------------------------------------

def test_attack_mapping():
    assert attack.techniques(["activity:login", "exploit:x", "activity:dropper"]) == \
        ["T1110.001", "T1190", "T1105"]
    assert attack.techniques(["probe:wrong-port-http"]) == ["T1595.001"]
    assert attack.techniques([], "syn") == ["T1595.001"]
    assert attack.techniques([], "decoy") == []
    d = attack.describe("T1110.001")
    assert d["url"] == "https://attack.mitre.org/techniques/T1110/001/"
    assert d["tactic"] == "Credential Access"
    for tags in attack.BY_TAG.values():
        for tid in tags:
            assert tid in attack.TECHNIQUES


# -- MISP sightings -------------------------------------------------------------------------

class Post:
    def __init__(self, status=200):
        self.status, self.calls = status, []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        session = self

        class R:
            status = session.status

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def text(self):
                return "{}"

        return R()


def test_misp_sightings(tmp_path):
    key = tmp_path / "key"
    key.write_text("secret\n")
    m = MispSightings(MispConfig(enabled=True, url="https://misp.example", key_file=key,
                                 min_level=2))
    m.observe({"ip": "192.0.2.1", "t": T, "k": "decoy", "iv": 2})
    m.observe({"ip": "192.0.2.2", "t": T, "k": "syn", "iv": 0})
    m.observe({"ip": "192.0.2.3", "t": T, "k": "payload", "iv": 3, "rs": "censys"})
    m.observe({"ip": "192.0.2.4", "t": T, "k": "session", "tg": ["activity:shell"]})
    m.observe({"ip": "192.0.2.5", "t": T, "k": "udp", "iv": 3,
               "bs": {"type": "reflection"}})
    session = Post()
    asyncio.run(m.send(session))
    url, kwargs = session.calls[0]
    assert url == "https://misp.example/sightings/add"
    assert sorted(kwargs["json"]["values"]) == ["192.0.2.1", "192.0.2.4"]
    assert kwargs["headers"]["Authorization"] == "secret" and m.sent == 2
    # Not again within repeat_h; and a failure keeps the queue.
    m.observe({"ip": "192.0.2.1", "t": T + 60, "k": "decoy", "iv": 3})
    assert m.pending == {}
    m.observe({"ip": "192.0.2.9", "t": T, "k": "decoy", "iv": 3})
    asyncio.run(m.send(Post(status=403)))
    assert "192.0.2.9" in m.pending and m.error


def test_misp_config_needs_url_and_key():
    try:
        MispConfig(enabled=True)
    except ValueError:
        pass
    else:
        raise AssertionError("misp.enabled without url/key must fail")


# -- bot variants ---------------------------------------------------------------------------

BASE = ["enable", "system", "shell", "sh", "cd /tmp || cd /var/run", "wget <url>",
        "chmod 777 bins.sh", "sh bins.sh"]


def test_shell_variants_group_alike_sessions():
    a = shingles(BASE)
    b = shingles([*BASE[:5], "cd /mnt", *BASE[5:]])
    assert jaccard(a, b) > 0.5
    assert jaccard(a, shingles(["cat /proc/cpuinfo", "uname -a", "nproc"])) < 0.2
    c = ShellClusters()
    assert c.add("192.0.2.1", BASE, T) is None  # one sequence: not a pattern yet
    variant, members = c.add("192.0.2.2", [*BASE[:5], "cd /mnt", *BASE[5:]], T + 1)
    assert {ip for ip, _ in members} == {"192.0.2.1", "192.0.2.2"}
    _, members = c.add("192.0.2.3", BASE, T + 2)
    assert members == [("192.0.2.3", T + 2)]
    assert c.add("192.0.2.4", ["cat /proc/cpuinfo", "uname -a"], T) is None


def test_correlator_joins_variant_pattern():
    corr = Correlator(86400)
    for i, extra in enumerate((["cd /mnt"], ["cd /root"], [])):
        cmds = [*BASE[:5], *extra, *BASE[5:]]
        corr.observe({"ip": f"192.0.2.{i}", "t": T + i, "k": "session", "a": "vps",
                      "d": {"commands": cmds}})
    rows = corr.list_patterns("variant", 0)
    assert len(rows) == 1 and rows[0]["sources"] == 3
    assert rows[0]["label"].startswith("3 variants of:")
