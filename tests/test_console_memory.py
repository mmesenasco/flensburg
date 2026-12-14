import asyncio
import json
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import NOW, ev, lines, make_web, rec

from flensburg.console.config import HistoryConfig, LookupConfig, MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.filters import Filters
from flensburg.console.lookup import LookupError_, Lookups
from flensburg.console.memory import DAY, LongMemory, day_of
from flensburg.console.store import Store
from flensburg.console.web import ConsoleWeb


def syn(n, ip, port, t):
    return ev(n, ip=ip, dp=port, t=t, d={"ttl": 240, "window": 1024, "tcp_options": ""},
              g={"cc": "NL", "asn": 64500, "org": "Example"})


def feed(mem, corr, events, now):
    for e in events:
        mem.observe(e, corr.observe(e, now))


def test_long_memory_days_and_reload(tmp_path):
    today = time.time()
    mem = LongMemory(MemoryConfig(), tmp_path)
    corr = Correlator(86400)
    feed(mem, corr, [syn(1, "192.0.2.1", 23, today - 3 * DAY),
                     syn(2, "192.0.2.1", 23, today), syn(3, "192.0.2.1", 2323, today),
                     syn(4, "192.0.2.2", 23, today),
                     ev(5, ip="192.0.2.1", k="summary", t=today)], today)
    mem.flush()
    hist = mem.source_history("192.0.2.1")
    assert hist["active_days"] == 2 and hist["records"] == 3
    assert hist["days"][-1]["ports"] == [[23, 1], [2323, 1]]
    pid = next(iter(corr.patterns))
    phist = mem.pattern_history(pid)
    assert phist["days"][-1]["sources"] == 2
    assert phist["first_seen"] == pytest.approx(today - 3 * DAY)
    assert mem.source_days(["192.0.2.1", "192.0.2.2", "x"]) == {"192.0.2.1": 2, "192.0.2.2": 1}
    mem.close()
    # After a restart today's counts continue instead of starting again.
    again = LongMemory(MemoryConfig(), tmp_path)
    again.observe(syn(6, "192.0.2.1", 23, today), [(pid, "tcp", "x")])
    again.flush()
    assert again.source_history("192.0.2.1")["days"][-1]["n"] == 3
    assert again.pattern_history(pid)["days"][-1]["sources"] == 2
    assert again.started_day == day_of(today - 3 * DAY)


def test_new_patterns_and_retention(tmp_path):
    now = time.time()
    mem = LongMemory(MemoryConfig(days=7), tmp_path)
    corr = Correlator(10 * DAY)
    feed(mem, corr, [syn(1, "192.0.2.1", 23, now - 5 * DAY)], now)
    old_pid = next(iter(corr.patterns))
    http = ev(2, ip="192.0.2.9", k="payload", dp=80, t=now,
              d={"protocol": "http", "method": "GET", "path": "/new"})
    feed(mem, corr, [http], now)
    new_pid = [p for p in corr.patterns if p != old_pid][0]
    assert mem.is_new(new_pid, now, 24) and not mem.is_new(old_pid, now, 24)
    mem.flush()
    mem.mark_alerted(new_pid)
    assert mem.enforce_retention(now + 4 * DAY) >= 1
    assert mem.source_history("192.0.2.1")["active_days"] == 0
    mem.close()
    assert new_pid in LongMemory(MemoryConfig(days=7), tmp_path).alerted


def test_port_set_patterns_in_memory(tmp_path):
    now = time.time()
    mem = LongMemory(MemoryConfig(), tmp_path)
    corr = Correlator(86400)
    for i, ip in enumerate(["192.0.2.1", "192.0.2.2"]):
        corr.observe(syn(i * 2, ip, 23, now), now)
        corr.observe(syn(i * 2 + 1, ip, 2323, now), now)
    sets = corr.port_set_patterns(now - 3600)
    mem.observe_port_sets(sets, now)
    mem.flush()
    pid = next(iter(sets))
    assert mem.pattern_history(pid)["days"][-1]["sources"] == 2


def test_frequency_and_label_filters():
    events = [ev(1, ip="192.0.2.1"), ev(2, ip="192.0.2.1"), ev(3, ip="192.0.2.1"),
              ev(4, ip="192.0.2.2"), ev(5, ip="192.0.2.3")]

    def ids(q, labels=None):
        f = Filters.from_query({"w": "0", **q})
        f.labels = labels or {}
        return [e["id"] for e in f.select(lines(*events), now=NOW)]

    assert ids({"minn": "2"}) == [1, 2, 3]
    assert ids({"maxn": "1"}) == [4, 5]
    labels = {"192.0.2.2": "Telnet botnet"}
    assert ids({"lab": "telnet botnet"}, labels) == [4]
    assert ids({"lab": "*"}, labels) == [4]
    assert ids({"lab": "-"}, labels) == [1, 2, 3, 5]
    srcs = Filters.from_query({"w": "0", "minn": "2"}).sources(lines(*events), now=NOW)
    assert list(srcs) == ["192.0.2.1"]


def test_notes_in_store(tmp_path):
    store = Store(HistoryConfig(), tmp_path)
    store.save_note("ip:192.0.2.1", "telnet botnet", "seen every night")
    store.save_note("pattern:0123456789abcdef", "", "only a note")
    assert store.labels() == {"ip:192.0.2.1": "telnet botnet"}
    for target, label in (("host:x", ""), ("ip:192.0.2.1", "<b>"), ("ip:1.1.1.1", "x" * 41)):
        with pytest.raises(ValueError):
            store.save_note(target, label, "")
    store.save_note("ip:192.0.2.1", "", "")  # empty: removed
    assert list(store.notes()) == ["pattern:0123456789abcdef"]


def test_rdns(monkeypatch):
    lookups = Lookups(LookupConfig())

    async def scenario():
        loop = asyncio.get_running_loop()

        async def getnameinfo(addr, flags):
            return ("scanner.example.net", "0")

        async def getaddrinfo(host, port):
            return [(2, 1, 6, "", ("8.8.8.8", 0))]

        monkeypatch.setattr(loop, "getnameinfo", getnameinfo)
        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        first = await lookups.rdns("8.8.8.8")
        second = await lookups.rdns("8.8.8.8")
        with pytest.raises(LookupError_, match="public"):
            await lookups.rdns("10.0.0.1")
        with pytest.raises(LookupError_, match="off"):
            await Lookups(LookupConfig(rdns=False)).rdns("8.8.8.8")
        return first, second

    first, second = asyncio.run(scenario())
    assert first == {"name": "scanner.example.net", "confirmed": True, "cached": False}
    assert second["cached"]


def test_memory_endpoints(tmp_path):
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
    changes = {"X-Requested-With": "flensburg"}

    async def scenario(client):
        out = {}
        out["note"] = await (await client.put("/api/notes/ip:192.0.2.1", headers=changes,
                                              json={"label": "mirai", "note": "x"})).json()
        out["badnote"] = (await client.put("/api/notes/ip:192.0.2.1", headers=changes,
                                           json={"label": "<x>"})).status
        out["notes"] = await (await client.get("/api/notes")).json()
        out["source"] = await (await client.get("/api/source/192.0.2.1")).json()
        rows = await (await client.get("/api/patterns?kind=tcp&sort=new")).json()
        out["rows"] = rows
        out["pattern"] = await (await client.get(f"/api/patterns/{rows[0]['id']}")).json()
        out["ips"] = await (await client.get(
            f"/api/export/ips.txt?pattern={rows[0]['id']}")).text()
        out["labelled"] = await (await client.get(
            "/api/export/ips.txt?w=0&lab=mirai")).text()
        out["nopattern"] = (await client.get("/api/export/ips.txt?pattern=0000")).status
        return out

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await scenario(client)

    out = asyncio.run(main())
    assert out["note"]["label"] == "mirai" and out["badnote"] == 400
    assert out["notes"]["ip:192.0.2.1"]["note"] == "x"
    assert out["source"]["note"]["label"] == "mirai"
    assert out["source"]["history"]["active_days"] == 1
    assert out["rows"][0]["sources"] == 3 and out["rows"][0]["new"] is False
    assert out["pattern"]["history"]["days"][0]["sources"] == 3
    assert {m["days"] for m in out["pattern"]["members"]} == {1}
    assert sorted(out["ips"].splitlines()[1:]) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert out["labelled"].splitlines()[1:] == ["192.0.2.1"]
    assert out["nopattern"] == 404
    assert isinstance(web, ConsoleWeb) and json.dumps(out["rows"])


def test_damaged_databases_are_set_aside(tmp_path):
    (tmp_path / "console.db").write_bytes(b"this is not a database" * 100)
    (tmp_path / "memory.db").write_bytes(b"neither is this" * 100)
    store = Store(HistoryConfig(), tmp_path)
    store.add(1, 1.0, "{}", None)
    store.flush()
    assert store.count() == 1 and "moved to console.db.broken-" in store.reset_reason
    mem = LongMemory(MemoryConfig(), tmp_path)
    assert mem.reset_reason and mem.source_history("x")["days"] == []
    assert len(list(tmp_path.glob("*.broken-*"))) == 2


def test_databases_keep_temporary_data_in_memory(tmp_path):
    store = Store(HistoryConfig(), tmp_path)
    mem = LongMemory(MemoryConfig(), tmp_path)
    assert store.db.execute("PRAGMA temp_store").fetchone()[0] == 2
    assert mem.db.execute("PRAGMA temp_store").fetchone()[0] == 2
    for i in range(1, 30):
        store.add(i, float(i), f'{{"id":{i}}}', None)
    store.flush()
    assert [json.loads(x)["id"] for x in store.recent(3)] == [27, 28, 29]
