import asyncio
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import ev, make_web, rec

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator, Investigations, jaccard, pearson
from flensburg.console.memory import LongMemory

NOW = 1_800_000_000.0


def syn(n, ip, port, t, window=1024, asn=64500, cc="NL"):
    return ev(n, ip=ip, dp=port, t=t, d={"ttl": 240, "window": window, "tcp_options": ""},
              g={"cc": cc, "asn": asn, "org": "Example"})


def build():
    c = Correlator(86400)
    n = 0
    for ip in ("192.0.2.1", "192.0.2.2"):
        for k, port in enumerate((23, 2323, 23)):
            n += 1
            c.observe(syn(n, ip, port, NOW + k * 10), NOW)
    n += 1
    c.observe(syn(n, "198.51.100.5", 22, NOW + 500, window=64240, asn=64501, cc="US"), NOW)
    for k, ip in enumerate(("192.0.2.2", "203.0.113.9")):
        c.observe(ev(100 + k, ip=ip, k="payload", dp=80, t=NOW + 2000 + k,
                     d={"protocol": "http", "method": "GET", "path": "/.env"}), NOW)
    return c


def test_helpers():
    assert jaccard({1, 2}, {2, 3}) == 0.33 and jaccard(set(), set()) is None
    assert pearson([1, 2, 3, 4], [2, 4, 6, 8]) == 1.0 and pearson([1, 1, 1], [1, 2, 3]) is None


def test_compare_sources():
    inv = Investigations(build())
    same = inv.compare_sources("192.0.2.1", "192.0.2.2")["same"]
    assert same["ports"] == 0.67 and same["tcp_fingerprint"] and same["network"]
    assert same["shared_ports"] == [23, 2323] and same["overlap_s"] == 20.0
    other = inv.compare_sources("192.0.2.1", "198.51.100.5")["same"]
    assert other["ports"] == 0.0 and not other["tcp_fingerprint"] and not other["network"]
    assert inv.compare_sources("192.0.2.1", "10.9.9.9") is None


def test_compare_patterns_and_network_and_timing():
    c = build()
    inv = Investigations(c)
    tcp = c.list_patterns("tcp", 0, now=NOW + 3000)[0]["id"]
    payload = c.list_patterns("payload", 0, now=NOW + 3000)[0]["id"]
    cmp = inv.compare_patterns(tcp, payload, 0, now=NOW + 3000)
    assert cmp["same"]["members"] == 1 and cmp["same"]["shared_members"] == ["192.0.2.2"]
    assert inv.compare_patterns(tcp, "nope", 0) is None
    net = inv.network(asn=64500)
    assert net["sources"] == 2 and net["name"] == "AS64500 Example"
    assert net["subnets"][0] == ["192.0.2.0/24", 2] and net["patterns"][0]["sources"] >= 2
    assert inv.network(net="192.0.2.0/24")["sources"] == 2
    assert inv.network(net="garbage") is None and inv.network() is None
    assert inv.network(asn=1)["sources"] == 0
    timing = inv.timing(tcp, 0, now=NOW + 3000)
    assert [len(m["times"]) for m in timing["members"]] == [4, 3]
    assert timing["shape"] == "started independently" and timing["start_span_s"] == 0.0
    assert inv.timing("nope", 0) is None


def test_investigation_endpoints(tmp_path):
    hub, web = make_web(tmp_path)
    corr = Correlator(86400)
    mem = LongMemory(MemoryConfig(), tmp_path)
    hub.correlator = web.correlator = corr
    hub.memory = web.memory = mem
    for i, ip in enumerate(["192.0.2.1", "192.0.2.2", "192.0.2.3"]):
        r = rec(i + 1, ip=ip, port=23)
        r["detail"] = {"ttl": 240, "window": 1024, "tcp_options": ""}
        hub.publish("vps", r)
    mem.flush()

    async def scenario(client):
        out = {}
        out["cmp"] = await (await client.get("/api/compare/sources?a=192.0.2.1&b=192.0.2.2")).json()
        out["cmp404"] = (await client.get("/api/compare/sources?a=192.0.2.1&b=x")).status
        rows = await (await client.get("/api/patterns?kind=tcp")).json()
        pid = rows[0]["id"]
        out["timing"] = await (await client.get(f"/api/patterns/{pid}/timing")).json()
        out["pcmp"] = await (await client.get(f"/api/compare/patterns?a={pid}&b={pid}")).json()
        out["net24"] = await (await client.get("/api/network?net=192.0.2.0/24")).json()
        out["netbad"] = (await client.get("/api/network?asn=x")).status
        out["netnone"] = (await client.get("/api/network")).status
        return out

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    out = asyncio.run(main())
    assert out["cmp"]["same"]["ports"] == 1.0 and len(out["cmp"]["same"]["days"]) == 1
    assert out["cmp404"] == 404
    assert len(out["timing"]["members"]) == 3
    assert out["pcmp"]["same"]["members"] == 3
    assert out["net24"]["sources"] == 3 and out["net24"]["days"][0]["sources"] == 3
    assert out["netbad"] == 400 and out["netnone"] == 400
    assert time.time()


def test_http_client_patterns():
    from flensburg.console.correlate import http_fingerprint

    go = {"protocol": "http", "method": "GET", "path": "/", "version": "HTTP/1.1",
          "headers": ["Host", "User-Agent", "Accept-Encoding"], "user_agent": "Mozilla/5.0"}
    assert http_fingerprint(go) == ("HTTP/1.1|Host,User-Agent,Accept-Encoding",
                                    "HTTP/1.1 · Host, User-Agent, Accept-Encoding")
    assert "all lower case; no Host header" in http_fingerprint(
        {"version": "HTTP/1.1", "headers": ["user-agent", "accept"]})[1]
    assert http_fingerprint({"headers": []}) is None and http_fingerprint({}) is None
    c = Correlator(86400)
    for n, (ip, ua) in enumerate([("192.0.2.1", "curl/8"), ("192.0.2.2", "Mozilla/5.0")]):
        c.observe(ev(n, ip=ip, k="payload", dp=80, t=NOW,
                     d={**go, "user_agent": ua}), NOW)
    rows = c.list_patterns("http", 0, now=NOW)
    assert len(rows) == 1 and rows[0]["sources"] == 2  # same client, different claims
    assert c.list_patterns("payload", 0, now=NOW) == []  # the user agents differ
