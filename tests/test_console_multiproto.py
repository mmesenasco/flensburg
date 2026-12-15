"""Multi-protocol sessions, echo markers, hourly window, scanner aliases."""

import base64
import json

from test_console_v2 import make_web, rec

from flensburg.console.actors import Actors
from flensburg.console.correlate import Correlator, echo_marker, record_protocols
from flensburg.console.scanners import canonical_org

T = 1_800_000_000.0


def payload(data: bytes, protocol):
    return {"protocol": protocol, "data_b64": base64.b64encode(data).decode()}


def test_record_protocols_and_marker():
    assert record_protocols({"ex": ["wrong-port-redis"]}, {}, "payload") == {"redis"}
    assert record_protocols({"ex": ["open-proxy-http"]}, {}, "payload") == {"http"}
    assert record_protocols({}, {"protocol": "tls"}, "payload") == {"tls"}
    assert record_protocols({"dx": {"id": "mongodb"}}, {}, "payload") == {"mongodb"}
    assert echo_marker(["/bin/busybox ECCHI", "cd /tmp"]) == "ECCHI"
    assert echo_marker(["/bin/busybox YTVJEG"]) == "YTVJEG"
    assert echo_marker(["/bin/busybox wget http://x/y"]) is None  # a real applet


def test_multi_protocol_pattern_groups_sources():
    corr = Correlator(10 ** 9)
    for ip in ("203.0.113.1", "203.0.113.2"):
        for i, proto in enumerate(("tls", "http", "redis")):
            corr.observe({"ip": ip, "t": T + i, "k": "payload", "a": "vps", "dp": 1000 + i,
                          "d": payload(b"x", proto)}, T + i)
    rows = corr.list_patterns("multi", 0)
    assert len(rows) == 1 and rows[0]["sources"] == 2
    assert "tls, http, redis" in rows[0]["label"] or "http, redis, tls" in rows[0]["label"]
    assert len(corr.sources["203.0.113.1"].protocols) == 3


def test_hub_tags_multi_protocol(tmp_path):
    hub, _ = make_web(tmp_path)
    corr = Correlator(10 ** 9)
    hub.correlator = corr
    for i, proto in enumerate(("tls", "http", "redis")):
        r = rec(i + 1, ip="203.0.113.9", port=2000 + i, kind="payload")
        r["detail"] = payload(b"data", proto)
        hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert "probe:multi-protocol" in e["tg"]


def test_marker_pattern_and_dossier_hours(tmp_path):
    corr = Correlator(10 ** 9)
    for ip in ("198.51.100.1", "198.51.100.2"):
        corr.observe({"ip": ip, "t": T, "k": "session", "a": "vps", "dp": 23,
                      "d": {"commands": ["/bin/busybox YTVJEG", "cd /tmp"]}}, T)
    rows = corr.list_patterns("marker", 0)
    assert rows and rows[0]["sources"] == 2 and "YTVJEG" in rows[0]["label"]
    d = Actors(corr).dossier(["198.51.100.1", "198.51.100.2"], {})
    assert any(p["kind"] == "marker" for p in d["patterns"])
    assert "hours_partial" in d and "hours_from" in d


def test_scanner_alias_normalisation():
    assert canonical_org("strechoid") == "stretchoid"
    assert canonical_org("stretchoid") == "stretchoid"
    assert canonical_org("censys") == "censys"
