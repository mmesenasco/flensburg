import asyncio
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import make_web, rec

from flensburg.console.tarpit import analyse, antenna_counters


def tarpit(n, ip, kind, port=22, duration=None, reason=None, received=0):
    r = rec(n, ip=ip, port=port, kind=kind)
    r["detail"] = {"handler": "tarpit", "style": "ssh"}
    if kind == "tarpit_exit":
        r["detail"].update({"reason": reason, "duration_s": duration,
                            "bytes_received": received})
    return r


def test_analyse():
    rows = [
        ("192.0.2.1", "tarpit_enter", 22, "vps", "ssh", None, None, None, "CN", "AS1", None),
        ("192.0.2.1", "tarpit_exit", 22, "vps", "ssh", "client_closed", 8.0, 21, "CN", "AS1",
         None),
        ("192.0.2.2", "tarpit_enter", 22, "vps", "ssh", None, None, None, "US", "AS2", None),
        ("192.0.2.2", "tarpit_exit", 22, "vps", "ssh", "max_duration", 3600.0, 0, "US", "AS2",
         None),
        ("192.0.2.3", "tarpit_enter", 2323, "vps", "banner", None, None, None, None, None,
         None),
    ]
    out = analyse(rows, {22: 40, 2323: 9}, 86400, {"vps": {"refused_limit": 3}})
    assert out["connections"] == 3 and out["exits"] == 2 and out["open"] == 1
    assert out["knocked"] == 49 and out["sources"] == 3 and out["held_s"] == 3608.0
    ssh = out["ports"][0]
    assert ssh["port"] == 22 and ssh["knocked"] == 40 and ssh["entered"] == 2
    assert ssh["reasons"] == {"client_closed": 1, "max_duration": 1} and ssh["talked"] == 1
    assert ssh["max_s"] == 3600.0 and ssh["median_s"] == 1804.0
    assert out["ports"][1]["entered"] == 1 and out["ports"][1]["median_s"] is None
    assert dict(out["buckets"])["under 10 s"] == 1 and dict(out["buckets"])["an hour or more"] == 1
    assert out["held"][0]["ip"] == "192.0.2.2" and out["held"][0]["ports"] == [22]
    assert antenna_counters({"uptime_s": 60, "counters": {"tarpit_refused_limit": 5}}) == {
        "refused_limit": 5, "throttled": 0, "seconds": 0, "uptime_s": 60, "version": None}
    assert antenna_counters(None) is None


def test_tarpit_endpoint(tmp_path):
    hub, web = make_web(tmp_path)
    web.antennas = lambda: {"vps": {"refused_limit": 2}}
    now = time.time()
    records = [rec(1, ip="192.0.2.1", port=22, kind="syn"),
               rec(2, ip="192.0.2.9", port=22, kind="syn"),
               rec(3, ip="192.0.2.9", port=80, kind="syn"),
               tarpit(4, "192.0.2.1", "tarpit_enter"),
               tarpit(5, "192.0.2.1", "tarpit_exit", duration=12.5, reason="client_closed")]
    for r in records:
        r["ts"] = now
        hub.publish("vps", r)
    hub.store.flush()

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await (await client.get("/api/tarpit?w=3600")).json()

    d = asyncio.run(main())
    assert d["ports"] == [{"port": 22, "style": "ssh", "knocked": 2, "entered": 1,
                           "connections": 1, "exits": 1, "held_s": 12.5, "median_s": 12.5,
                           "p90_s": 12.5, "max_s": 12.5, "reasons": {"client_closed": 1},
                           "talked": 0}]
    assert d["antennas"] == {"vps": {"refused_limit": 2}}
