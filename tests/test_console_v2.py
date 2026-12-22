import asyncio
import base64
import io
import json
import tarfile
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer

from flensburg.console.alerts import Alerts
from flensburg.console.config import AlertConfig, ConsoleConfig, HistoryConfig, LookupConfig
from flensburg.console.filters import FilterError, Filters
from flensburg.console.hub import Hub
from flensburg.console.ioc import IocStore
from flensburg.console.lookup import LookupError_, Lookups
from flensburg.console.scanners import ResearchScanners, parse_archive
from flensburg.console.store import Store
from flensburg.console.web import ConsoleWeb, _cell, hash_password

NOW = 1_800_000_000.0


def cfg(tmp_path, **extra):
    for name in ("ca.crt", "c.crt", "c.key"):
        (tmp_path / name).write_text("x")
    data = {
        "antennas": [{"name": "vps", "url": "https://198.51.100.1:8843",
                      "ca_file": str(tmp_path / "ca.crt"), "client_cert": str(tmp_path / "c.crt"),
                      "client_key": str(tmp_path / "c.key")}],
        "data_dir": str(tmp_path / "data"),
    }
    data.update(extra)
    return ConsoleConfig.model_validate(data)


def ev(n, ip="198.51.100.7", a="vps", k="syn", dp=22, t=NOW, **more):
    return {"id": n, "a": a, "seq": n, "t": t, "k": k, "ip": ip, "p": "tcp", "dp": dp,
            "x": more.pop("x", ""), "d": more.pop("d", {}), **more}


def lines(*events):
    return [[json.dumps(e) for e in events]]


# -- IoC "scored" lists (IPsum) -------------------------------------------------------------

def test_scored_list(tmp_path):
    c = cfg(tmp_path, ioc={"presets": ["ipsum"]})
    store = IocStore(c.ioc.all_feeds(), 1000)
    store.load_text("ipsum", "# IP\tnumber of (black)lists\n203.0.113.5\t7\n203.0.113.6\t1\n"
                             "bad line\n203.0.113.7\tx\n")
    assert store.lookup("203.0.113.5") == (["ipsum"], 7)
    assert store.lookup("203.0.113.6") == ([], 1)  # known, below min_score 3
    assert store.lookup("203.0.113.7") == ([], None)
    assert store.status()[0]["min_score"] == 3


# -- research scanners ----------------------------------------------------------------------

def make_archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_research_scanners(tmp_path):
    data = make_archive({
        "internet-scanners-main/cidr/censys_v4.txt": "192.0.2.0/24\n198.51.100.9/32\n",
        "internet-scanners-main/cidr/censys_v6.txt": "2001:db8:1::/48\n",
        "internet-scanners-main/cidr/shodan_v4.txt": "203.0.113.64/26\n",
        "internet-scanners-main/inactive/cidr/old_v4.txt": "10.0.0.0/8\n",
        "internet-scanners-main/README.md": "ignored",
    })
    by_org = parse_archive(data)
    assert set(by_org) == {"censys", "shodan"}
    rs = ResearchScanners(cfg(tmp_path).research, tmp_path)
    assert rs.due(now=0)
    rs.load(by_org)
    assert rs.match("192.0.2.77") == "censys"
    assert rs.match("198.51.100.9") == "censys"
    assert rs.match("203.0.113.100") == "shodan"
    assert rs.match("2001:db8:1::5") == "censys"
    assert rs.match("10.1.1.1") is None and rs.match("198.51.100.10") is None
    assert rs.status()["organisations"] == 2 and not rs.due(now=rs.updated + 60)


# -- lookups --------------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self, content_type=None):
        return self.body


class FakeSession:
    def __init__(self, status=200, body=None):
        self.calls = []
        self.status, self.body = status, body

    def get(self, url, **kwargs):
        self.calls.append(url)
        return FakeResponse(self.status, self.body)


def test_internetdb_lookup():
    body = {"ip": "8.8.8.8", "ports": [53, 443], "tags": ["cloud"], "vulns": [],
            "hostnames": ["dns.google"], "cpes": [], "extra": "dropped"}
    session = FakeSession(body=body)
    lookups = Lookups(LookupConfig(per_minute=2))

    async def scenario():
        first = await lookups.internetdb(session, "8.8.8.8")
        second = await lookups.internetdb(session, "8.8.8.8")
        with pytest.raises(LookupError_, match="public"):
            await lookups.internetdb(session, "192.168.1.1")
        with pytest.raises(LookupError_, match="not an address"):
            await lookups.internetdb(session, "x")
        await lookups.internetdb(session, "1.1.1.1")
        with pytest.raises(LookupError_, match="too many"):
            await lookups.internetdb(session, "9.9.9.9")
        missing = await Lookups(LookupConfig()).internetdb(FakeSession(404), "1.0.0.1")
        return first, second, missing

    first, second, missing = asyncio.run(scenario())
    assert first["ports"] == [53, 443] and "extra" not in first and not first["cached"]
    assert second["cached"] and len(session.calls) == 2
    assert missing["found"] is False


# -- store ----------------------------------------------------------------------------------

def test_store_history_cursors_views(tmp_path):
    store = Store(HistoryConfig(hours=1), tmp_path)
    for i in range(1, 6):
        store.add(i, NOW - 7200 + i * 1000, json.dumps(ev(i)))
    store.cursor("vps", 5)
    assert store.flush() == 5
    assert store.cursors() == {"vps": 5} and store.last_id() == 5
    assert [json.loads(x)["id"] for x in store.recent(2)] == [4, 5]
    assert [json.loads(x)["id"] for b in store.since(NOW - 3000) for x in b] == [5]
    assert store.enforce_retention(now=NOW) == 3 and store.count() == 2
    store.save_view("Only listed", "ioc=yes")
    assert store.views() == {"Only listed": "ioc=yes"} and store.view("x") is None
    with pytest.raises(ValueError, match="names"):
        store.save_view("bad/name", "")
    assert store.delete_view("Only listed") and not store.delete_view("Only listed")
    store.add_alert(9, NOW, '{"id":9}')
    assert store.alerts(5) == ['{"id":9}'] and store.last_id() == 9
    store.close()
    again = Store(HistoryConfig(), tmp_path)
    assert again.cursors() == {"vps": 5}


def test_store_size_cap(tmp_path):
    store = Store(HistoryConfig(max_mb=16), tmp_path)
    big = "x" * 50_000
    for i in range(1, 500):
        store.add(i, time.time(), json.dumps({"id": i, "pad": big}))
    store.flush()
    store.enforce_retention()
    assert store.size_bytes() <= 16 * 1024 * 1024 and store.count() < 499


# -- server-side filters --------------------------------------------------------------------

def test_filters_match_the_page():
    events = [
        ev(1, ip="198.51.100.7", dp=22, i=["feodo"], sc=5, g={"cc": "NL", "asn": 1}),
        ev(2, ip="192.0.2.1", dp=8080, rs="censys", g={"cc": "US", "asn": 2}),
        ev(3, ip="2001:db8::1", dp=443, k="payload", x="http /.env", d={"protocol": "http"}),
        ev(4, ip="198.51.100.7", a="home", dp=23, t=NOW - 3600),
        ev(5, ip="203.0.113.9", a="sumonly", k="summary", d={"ports": [21, 22]}),
    ]

    def ids(query, window=True):
        q = dict(query)
        if window:
            q.setdefault("w", "0")
        return [e["id"] for e in Filters.from_query(q).select(lines(*events), now=NOW)]

    assert ids({}) == [1, 2, 3, 4, 5]
    assert ids({}, window=False) == [1, 2, 3, 5]  # default 15 minutes
    assert ids({"ioc": "yes"}) == [1]
    assert ids({"ioc": "no", "rs": "hide"}) == [3, 4, 5]
    assert ids({"rs": "only"}) == [2]
    assert ids({"sc": "4"}) == [1]
    assert ids({"ports": "20-22"}) == [1, 5]
    assert ids({"noports": "22"}) == [2, 3, 4]
    assert ids({"src": "198.51.100.0/24"}) == [1, 4]
    assert ids({"nosrc": "2001:db8::"}) == [1, 2, 4, 5]
    assert ids({"cc": "nl,us"}) == [1, 2]
    assert ids({"noasn": "AS2"}) == [1, 3, 4, 5]
    assert ids({"text": ".env"}) == [3]
    assert ids({"text": "/HTTP \\/\\.env/"}) == [3]
    assert ids({"data": "1"}) == [3]
    assert ids({"k": "summary"}) == [5]
    assert ids({"a": "home"}) == [4]
    assert ids({"multi": "1"}) == [1, 4]
    sources = Filters.from_query({"w": "0"}).sources(lines(*events), now=NOW)
    assert sources["198.51.100.7"]["n"] == 2 and sources["198.51.100.7"]["a"] == {"vps", "home"}
    for bad in ({"ioc": "maybe"}, {"w": "x"}, {"text": "/(/"}, {"rs": "x"}):
        with pytest.raises(FilterError):
            Filters.from_query(bad)


# -- alerts ---------------------------------------------------------------------------------

def test_alerts():
    cfg = AlertConfig(new_listed_min_level=0, warmup_min=0, spike_min=5, spike_factor=3)
    alerts = Alerts(cfg, 86400)
    assert alerts.observe(ev(1, i=["feodo"], g={"country": "Netherlands"}), now=NOW)[0][
        "type"] == "new_listed_source"
    assert alerts.observe(ev(2, i=["feodo"]), now=NOW) == []  # seen already
    out = alerts.observe(ev(3, k="payload", dp=9200, x="http /"), now=NOW)
    assert [a["type"] for a in out] == ["new_data_port"]
    assert alerts.observe(ev(4, k="payload", dp=9200), now=NOW) == []
    spikes = []
    for i in range(10):
        spikes += alerts.observe(ev(10 + i, dp=5555, ip=f"192.0.2.{50 + i}"), now=NOW)
    assert [a["type"] for a in spikes] == ["port_spike"]  # once per port and window
    flood = Alerts(AlertConfig(new_listed_min_level=0, warmup_min=0), 86400)
    many = [a for i in range(30) for a in flood.observe(
        ev(100 + i, ip=f"192.0.2.{i + 1}", i=["feodo"]), now=NOW)]
    assert len(many) == 10 and flood.suppressed == 20
    quiet = Alerts(AlertConfig(warmup_min=60), 86400)
    assert quiet.observe(ev(1, i=["feodo"]), now=time.time()) == []
    learned = Alerts(AlertConfig(new_listed_min_level=0, warmup_min=0), 86400)
    learned.learn(ev(1, i=["feodo"]))
    assert learned.observe(ev(2, i=["feodo"]), now=NOW) == []


# -- web: views, exports, stream ------------------------------------------------------------

class NoGeo:
    ready = False

    def lookup(self, ip):
        return None


def make_web(tmp_path, **kwargs):
    c = cfg(tmp_path, ioc={"presets": [], "feeds": [{"name": "bad", "url": "https://x.example/a"}]})
    ioc = IocStore(c.ioc.all_feeds(), 1000)
    ioc.load_text("bad", "198.51.100.7\n")
    store = Store(HistoryConfig(), tmp_path)
    hub = Hub(NoGeo(), ioc, 100, store=store,
              alerts=Alerts(AlertConfig(new_listed_min_level=0, warmup_min=0), 86400))
    web = ConsoleWeb(hub, title="t", max_clients=4, max_rate=10, store=store, **kwargs)
    return hub, web


def rec(seq, ip="198.51.100.7", port=22, kind="syn"):
    return {"schema": "flensburg/1", "seq": seq,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            "sensor": "s", "kind": kind, "src_ip": ip, "src_port": 40000, "dst_port": port,
            "proto": "tcp", "detail": {}}


def test_views_and_exports(tmp_path):
    token = "t" * 40
    users = {"ana": hash_password("correct horse battery")}
    hub, web = make_web(tmp_path, users=users, export_token=token)
    hub.publish("vps", rec(1))
    hub.publish("vps", rec(2, ip="=cmd|calc", port=80))
    hub.publish("vps", rec(3, ip="192.0.2.3", port=80))
    auth = {"Authorization": "Basic " + base64.b64encode(b"ana:correct horse battery").decode()}
    changes = {**auth, "X-Requested-With": "flensburg"}

    async def scenario(client):
        out = {}
        out["csrf"] = (await client.put("/api/views/listed", json={"q": "ioc=yes"},
                                        headers=auth)).status
        r = await client.put("/api/views/listed", json={"q": "ioc=yes&w=0"}, headers=changes)
        out["saved"] = await r.json()
        out["bad"] = (await client.put("/api/views/x", json={"q": "ioc=maybe"},
                                       headers=changes)).status
        out["csv"] = await (await client.get("/api/export/events.csv?w=0", headers=auth)).text()
        out["json"] = await (await client.get("/api/export/events.json?w=0&ports=80",
                                              headers=auth)).json()
        out["ips_view"] = await (await client.get(
            f"/api/export/ips.txt?view=listed&token={token}")).text()
        out["ips_badtoken"] = (await client.get("/api/export/ips.txt?token=nope")).status
        out["csv_token"] = (await client.get(f"/api/export/events.csv?token={token}")).status
        out["deleted"] = await (await client.delete("/api/views/listed",
                                                    headers=changes)).json()
        out["alerts"] = await (await client.get("/api/alerts", headers=auth)).json()
        return out

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    out = asyncio.run(main())
    assert out["csrf"] == 403 and out["bad"] == 400
    assert out["saved"] == {"listed": "ioc=yes&w=0"} and out["deleted"] == {}
    assert "'=cmd|calc" in out["csv"] and out["csv"].splitlines()[0].startswith("time,antenna")
    assert [e["seq"] for e in out["json"]] == [2, 3]
    assert out["ips_view"].splitlines()[1:] == ["198.51.100.7"]
    assert out["ips_badtoken"] == 401 and out["csv_token"] == 401
    assert [a["type"] for a in out["alerts"]] == ["new_listed_source"]


def test_stream_burst_is_not_skipped(tmp_path):
    hub, web = make_web(tmp_path)

    async def scenario(client):
        resp = await client.get("/api/stream?backlog=0")
        await asyncio.sleep(0.1)
        for i in range(150):  # 15 seconds' worth at max_rate 10: inside the burst
            hub.publish("vps", rec(i + 1, ip=f"192.0.2.{i % 250 + 1}"))
        got, skipped, buf = 0, 0, b""
        deadline = time.monotonic() + 5
        while got < 150 and time.monotonic() < deadline:
            buf += await asyncio.wait_for(resp.content.readany(), 5)
            for block in buf.split(b"\n\n")[:-1]:
                text = block.decode()
                if "event: batch" in text:
                    got += len(json.loads(text.split("data: ", 1)[1]))
                if "event: skipped" in text:
                    skipped += int(text.split("data: ", 1)[1])
            buf = buf.split(b"\n\n")[-1]
        resp.close()
        return got, skipped

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    got, skipped = asyncio.run(main())
    assert got == 150 and skipped == 0


def test_restore_after_restart(tmp_path):
    hub, _ = make_web(tmp_path)
    for i in range(1, 4):
        hub.publish("vps", rec(i))
    hub.store.flush()
    hub.store.close()
    again, _ = make_web(tmp_path)
    again.restore()
    records = [line for line in again.buffer if json.loads(line).get("k") != "sensor"]
    markers = [line for line in again.buffer if json.loads(line).get("k") == "sensor"]
    assert len(records) == 3 and len(again.alerts) == 1
    # A restart leaves a marker in the record stream so the discontinuity explains itself.
    assert len(markers) == 1 and json.loads(markers[0])["d"]["event"] == "restart"
    again.publish("vps", rec(4))
    last = json.loads(again.buffer[-1])
    assert last["id"] > json.loads(again.buffer[-2])["id"]
    assert again.alerts[-1] == hub.alerts[-1]  # the listed source is not announced again
    assert again.store.cursors() == {"vps": 3}


def test_csv_cells_are_defused():
    assert _cell("=1+1") == "'=1+1" and _cell("-x") == "'-x" and _cell("ok") == "ok"
    assert _cell(5) == 5


def test_summaries_of_raw_antennas_are_not_counted_twice():
    events = [ev(1, a="raw"), ev(2, a="raw", k="summary", d={"ports": [22]}),
              ev(3, a="sum", k="summary", d={"ports": [22]})]
    assert [e["id"] for e in Filters.from_query({"w": "0"}).select(lines(*events), now=NOW)] \
        == [1, 3]
    only = Filters.from_query({"w": "0", "k": "summary"}).select(lines(*events), now=NOW)
    assert [e["id"] for e in only] == [2, 3]


# -- correlation ----------------------------------------------------------------------------

from flensburg.console.correlate import (  # noqa: E402
    Correlator,
    payload_signature,
    rhythm,
    sweep,
    tcp_fingerprint,
)


def syn(n, ip, port, t, ttl=240, window=1024, options=""):
    return ev(n, ip=ip, dp=port, t=t, d={"ttl": ttl, "window": window, "tcp_options": options},
              g={"cc": "NL", "asn": 64500, "org": "Example"})


def test_fingerprints_and_signatures():
    assert tcp_fingerprint({"ttl": 243, "window": 1024, "tcp_options": ""})[1].startswith(
        "masscan-like")
    assert tcp_fingerprint({"ttl": 40, "window": 1024, "tcp_options": "M1460"})[1].startswith(
        "nmap")
    assert "Linux" in tcp_fingerprint({"ttl": 52, "window": 64240,
                                       "tcp_options": "M1460,S,T,N,W7"})[1]
    assert "Windows" in tcp_fingerprint({"ttl": 113, "window": 8192, "tcp_options": "M1460"})[1]
    assert tcp_fingerprint({}) is None
    http = payload_signature("payload", {"protocol": "http", "method": "GET", "path": "/.env",
                                         "user_agent": "curl/8"})
    assert http[0] == "payload" and http[2] == "HTTP GET /.env · curl/8"
    raw1 = payload_signature("payload", {"protocol": "unknown", "text": "\\x00abc"})
    raw2 = payload_signature("payload", {"protocol": "unknown", "text": "\\x00abc"})
    assert raw1 == raw2 and raw1[1] != raw1[2]
    assert payload_signature("payload", {"protocol": "unknown"}) is None
    decoy = payload_signature("decoy", {"module": "ssh", "logtype": 4002,
                                        "logdata": {"USERNAME": "root", "PASSWORD": "[redacted]"}})
    assert decoy[2] == "ssh decoy · event 4002 · user root"


def test_rhythm_and_sweep():
    assert rhythm([0, 10, 20, 30, 40, 50])["kind"] == "regular (scripted)"
    assert rhythm([0, 1, 50, 51, 400, 401, 2000])["kind"] == "bursty"
    assert rhythm([0, 1]) is None
    assert sweep([1, 2, 3, 5, 8, 13, 21]) == "ascending sweep"
    assert sweep([80, 22, 443, 23, 3389, 8080, 21]) == "random order"
    assert sweep([22, 22, 22]) is None


def test_correlator_patterns_and_profile():
    c = Correlator(keep_s=86400, max_sources=1000)
    # three masscan-like sources on the same two ports, one Linux source with a payload
    for i, ip in enumerate(["192.0.2.1", "192.0.2.2", "198.51.100.3"]):
        for j, port in enumerate([23, 2323]):
            c.observe(syn(i * 10 + j, ip, port, NOW + i + j), now=NOW)
    c.observe(syn(50, "192.0.2.9", 80, NOW, ttl=52, window=64240, options="M1460,S,T,N,W7"),
              now=NOW)
    for n, ip in ((60, "192.0.2.9"), (61, "203.0.113.4")):
        c.observe(ev(n, ip=ip, k="payload", dp=80, t=NOW,
                     d={"protocol": "http", "method": "GET", "path": "/.env"}), now=NOW)
    tcp = c.list_patterns("tcp", 3600, now=NOW + 10)
    assert len(tcp) == 1 and tcp[0]["sources"] == 3 and tcp[0]["label"].startswith("masscan")
    assert tcp[0]["countries"] == [["NL", 3]]
    ports = c.list_patterns("ports", 3600, now=NOW + 10)
    assert ports[0]["label"] == "2 ports: 23,2323" and ports[0]["sources"] == 3
    payload = c.list_patterns("payload", 3600, now=NOW + 10)
    assert payload[0]["label"] == "HTTP GET /.env" and payload[0]["sources"] == 2
    detail = c.pattern(ports[0]["id"], 3600, now=NOW + 10)
    assert {m["ip"] for m in detail["members"]} == {"192.0.2.1", "192.0.2.2", "198.51.100.3"}
    one = c.pattern(tcp[0]["id"], 3600, now=NOW + 10)
    assert one["records"] == 6 and sum(n for _, n in one["activity"]) == 6
    assert c.pattern("nope", 3600, now=NOW) is None
    profile = c.profile("192.0.2.1")
    assert profile["kinds"] == {"syn": 2} and profile["ports"] == [[23, 1], [2323, 1]]
    assert {p["kind"] for p in profile["patterns"]} == {"tcp", "ports"}
    assert [n["ip"] for n in profile["neighbours"]] == ["192.0.2.2", "192.0.2.9"]
    assert profile["same_network"] == 3
    c.prune(NOW + 2 * 86400)
    assert not c.sources and not c.patterns


def test_correlator_limits_sources():
    c = Correlator(keep_s=86400, max_sources=1000)
    for i in range(1500):
        c.observe(syn(i, f"10.0.{i // 250}.{i % 250}", 22, NOW + i), now=NOW)
    c.prune(NOW + 1500)
    assert len(c.sources) == 1000 and "10.0.0.0" not in c.sources


def test_source_and_pattern_endpoints(tmp_path):
    hub, web = make_web(tmp_path)
    hub.correlator = web.correlator = Correlator(86400)
    for i, ip in enumerate(["192.0.2.1", "192.0.2.2"]):
        r = rec(i + 1, ip=ip, port=23)
        r["detail"] = {"ttl": 240, "window": 1024, "tcp_options": ""}
        hub.publish("vps", r)

    async def scenario(client):
        out = {}
        out["source"] = await (await client.get("/api/source/192.0.2.1")).json()
        out["missing"] = (await client.get("/api/source/192.0.2.200")).status
        out["bad"] = (await client.get("/api/source/nope")).status
        out["list"] = await (await client.get("/api/patterns?kind=tcp&w=3600")).json()
        out["badkind"] = (await client.get("/api/patterns?kind=x")).status
        pid = out["list"][0]["id"]
        out["one"] = await (await client.get(f"/api/patterns/{pid}")).json()
        return out

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    out = asyncio.run(main())
    assert out["source"]["profile"]["n"] == 1 and len(out["source"]["records"]) == 1
    assert out["missing"] == 404 and out["bad"] == 400 and out["badkind"] == 400
    assert out["list"][0]["sources"] == 2 and len(out["one"]["members"]) == 2


def test_store_upgrades_an_old_database(tmp_path):
    import sqlite3

    db = sqlite3.connect(tmp_path / "console.db")
    db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, line TEXT NOT NULL)")
    db.execute("INSERT INTO events VALUES (1, 1.0, '{}')")
    db.commit()
    db.close()
    store = Store(HistoryConfig(), tmp_path)
    store.add(2, 2.0, '{"ip":"192.0.2.1"}', "192.0.2.1")
    store.flush()
    assert store.records_of("192.0.2.1") == ['{"ip":"192.0.2.1"}'] and store.count() == 2


def test_export_streams_past_the_old_limit(tmp_path, monkeypatch):
    from flensburg.console import web as webmod
    monkeypatch.setattr(webmod, "EXPORT_CHUNK", 7)
    hub, web = make_web(tmp_path)
    hub.repeats.keep = 0
    for i in range(1, 51):
        hub.publish("vps", rec(i, ip=f"192.0.2.{i % 5}", port=80))
    hub.publish("vps", rec(51, ip="198.51.100.200", port=80))

    async def scenario(client):
        js = await (await client.get("/api/export/events.json?w=0")).json()
        nd = await (await client.get("/api/export/events.jsonl?w=0")).text()
        csv_text = await (await client.get("/api/export/events.csv?w=0")).text()
        many = await (await client.get("/api/export/events.jsonl?w=0&minn=2")).text()
        return js, nd, csv_text, many

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    js, nd, csv_text, many = asyncio.run(main())
    assert [e["seq"] for e in js] == list(range(1, 52))
    assert [json.loads(line)["seq"] for line in nd.splitlines()] == list(range(1, 52))
    assert len(csv_text.splitlines()) == 52
    kept = {json.loads(line)["ip"] for line in many.splitlines()}
    assert "198.51.100.200" not in kept and len(kept) == 5
