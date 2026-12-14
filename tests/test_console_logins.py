import asyncio
import base64
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import NOW, ev, lines, make_web

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.filters import Filters
from flensburg.console.intel import credentials
from flensburg.console.memory import DAY, LongMemory


def raw(protocol, data):
    return {"protocol": protocol, "data_b64": base64.b64encode(data).decode()}


def test_credentials_from_records():
    assert credentials("decoy", {"module": "ssh", "logdata": {"USERNAME": "root",
                                                               "PASSWORD": "admin"}}) == [
        ["ssh", "root", "admin"]]
    assert credentials("decoy", {"module": "ftp", "logdata": {"USERNAME": "[redacted]",
                                                               "PASSWORD": "[redacted]"}}) == [
        ["ftp", None, None]]
    assert credentials("decoy", {"module": "http", "logdata": {"PATH": "/"}}) == []
    basic = base64.b64encode(b"admin:12345").decode()
    assert credentials("payload", raw("http", f"GET / HTTP/1.1\r\nAuthorization: Basic {basic}"
                                              "\r\n\r\n".encode())) == [["http", "admin", "12345"]]
    assert credentials("payload", raw("http", b"GET / HTTP/1.1\r\nAuthorization: [redacted]"
                                              b"\r\n\r\n")) == []
    assert credentials("payload", raw("redis", b"*2\r\n$4\r\nAUTH\r\n$6\r\nfoobar\r\n")) == [
        ["redis", None, "foobar"]]
    assert credentials("payload", raw("unknown", b"USER anonymous\r\nPASS guest@\r\n")) == [
        ["ftp", "anonymous", "guest@"]]
    assert credentials("syn", {}) == []


def login(n, ip, user, password, t=NOW):
    return ev(n, ip=ip, k="decoy", dp=22, t=t, d={"module": "ssh"},
              cr=[["ssh", user, password]])


def test_logins_wordlists_and_summary():
    c = Correlator(86400)
    order = [("root", "root"), ("admin", "admin"), ("root", "12345"), ("user", "user")]
    for i, ip in enumerate(("192.0.2.1", "192.0.2.2")):
        for j, (u, p) in enumerate(order):
            c.observe(login(10 * i + j, ip, u, p), NOW)
    c.observe(login(30, "192.0.2.3", "root", "root"), NOW)
    c.observe(login(31, "192.0.2.3", "root", "root"), NOW)
    c.observe(login(32, "192.0.2.4", None, None), NOW)
    wordlists = c.list_patterns("wordlist", 0, now=NOW)
    assert len(wordlists) == 1 and wordlists[0]["sources"] == 2
    assert wordlists[0]["label"] == "opens with root / root, admin / admin, root / 12345"
    pairs = c.list_patterns("cred", 0, now=NOW)
    assert pairs[0]["label"] == "root / root" and pairs[0]["sources"] == 3
    summary = c.credentials(0, now=NOW)
    assert summary["sources"] == 3
    assert summary["users"][0] == ["root", 3, 6]
    assert summary["pairs"][0][:4] == ["root", "root", 3, 4]
    assert summary["pairs"][0][4] == pairs[0]["id"]
    assert summary["services"] == [("ssh", 10)]
    assert c.profile("192.0.2.3")["credentials"] == [["root", "root", 2]]


def test_only_here_filter():
    events = [ev(0, ip="192.0.2.1", a="a"), ev(1, ip="192.0.2.1", a="b"),
              ev(2, ip="192.0.2.2", a="a"), ev(3, ip="192.0.2.3", a="b")]

    def ips(q):
        return [e["ip"] for e in Filters.from_query({"w": "0", **q}).select(lines(*events),
                                                                           now=NOW)]
    assert ips({"one": "1"}) == ["192.0.2.2", "192.0.2.3"]
    # Seen by "b" too: not only here, even when the page shows antenna "a" alone.
    assert ips({"one": "1", "a": "a"}) == ["192.0.2.2"]
    assert ips({"multi": "1"}) == ["192.0.2.1", "192.0.2.1"]


def test_changes_from_day_to_day(tmp_path):
    mem = LongMemory(MemoryConfig(), tmp_path)
    corr = Correlator(86400 * 30)
    today = time.time()
    day = int(today // DAY)

    def at(d, hour=12):
        return d * DAY + hour * 3600

    def feed(events, now):
        for e in events:
            mem.observe(e, corr.observe(e, now))

    feed([ev(1, ip="192.0.2.1", dp=23, t=at(day - 5), g={"cc": "NL", "asn": 64500}),
          ev(2, ip="192.0.2.1", dp=23, t=at(day - 2), g={"cc": "NL", "asn": 64500}),
          ev(3, ip="192.0.2.2", dp=23, t=at(day - 2), g={"cc": "NL", "asn": 64500}),
          ev(4, ip="192.0.2.1", dp=23, t=at(day - 1), g={"cc": "NL", "asn": 64500}),
          ev(5, ip="192.0.2.3", dp=37215, t=at(day - 1), g={"cc": "CN", "asn": 64501}),
          ev(6, ip="192.0.2.4", dp=37215, t=at(day - 1), g={"cc": "CN", "asn": 64501}),
          login(7, "192.0.2.3", "root", "root", t=at(day - 1))], today)
    mem.flush()
    d = mem.changes(day - 1)
    assert d["sources"] == [3, 2] and d["records"] == [4, 2]
    assert d["new_sources"] == 2 and d["returning_sources"] == 0 and d["gone_sources"] == 1
    assert d["new_ports"] == [[37215, 2]]
    assert d["ports"]["up"][0] == [37215, 2, 0] and d["ports"]["down"][0] == [23, 1, 2]
    assert d["countries"]["up"] == [["CN", 2, 0]]
    assert {p["kind"] for p in d["new_patterns"]} >= {"cred"}

    _, web = make_web(tmp_path, memory=mem, correlator=corr)

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            changes = await (await client.get("/api/changes?ago=1")).json()
            bad = (await client.get("/api/changes?ago=x")).status
            creds = await (await client.get("/api/credentials?w=0")).json()
            return changes, bad, creds

    changes, bad, creds = asyncio.run(main())
    assert changes["sources"] == [3, 2] and bad == 400
    assert creds["pairs"][0][:2] == ["root", "root"]
