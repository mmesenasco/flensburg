"""A campaign's download servers over time, and which logins lead to a download."""

import asyncio
import json
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_repeats import console, session
from test_console_v2 import make_web

from flensburg.console.actors import merge_servers
from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.memory import DAY, LongMemory, day_of

A, B = "192.0.2.10", "192.0.2.11"


def sent(seq, ip, server, password="xc3511"):
    r = session(seq, ip=ip, server=server, password=password)
    r["detail"]["text"] = "\n".join(r["detail"]["commands"])
    return r


def test_server_history(tmp_path):
    corr, mem = Correlator(86400), LongMemory(MemoryConfig(), tmp_path)
    hub, web = make_web(tmp_path, memory=mem, correlator=corr)
    hub.correlator, hub.memory = corr, mem
    hub.publish("vps", sent(1, A, "45.95.147.10"))
    hub.publish("vps", sent(2, B, "45.95.147.10"))
    hub.publish("vps", sent(3, B, "45.95.147.11"))
    mem.flush()
    old = time.time() - 5 * DAY  # a server used days ago, gone from the correlation
    with mem.lock:
        mem.db.execute("INSERT INTO patterns_seen VALUES ('gone', 'host', '45.95.147.9', ?, ?, 0)",
                       (old, old + 60))
        mem.db.execute("INSERT INTO pattern_days VALUES ('gone', ?, 7, 40)", (day_of(old),))
        mem.db.execute("INSERT INTO source_days (ip, day, n, patterns) VALUES (?, ?, 1, ?)",
                       (A, day_of(old), json.dumps(["gone", "other"])))

    async def scenario():
        async with TestClient(TestServer(web.app())) as client:
            r = await client.get(f"/api/actors/dossier?w=0&ips={A},{B}")
            return await r.json()

    rows = asyncio.run(scenario())["servers"]
    assert [(r["host"], r["members"]) for r in rows] == [
        ("45.95.147.9", 1), ("45.95.147.10", 2), ("45.95.147.11", 1)]
    assert rows[0]["peak"] == 7 and rows[0]["records"] == 40


def test_servers_without_a_long_memory(tmp_path):
    hub = console(tmp_path)
    hub.publish("vps", sent(1, A, "45.95.147.10"))
    assert [r["host"] for r in merge_servers(hub.correlator, [A], {})] == ["45.95.147.10"]


def test_downloads_by_login(tmp_path):
    hub = console(tmp_path)
    hub.memory = mem = LongMemory(MemoryConfig(), tmp_path)
    for i in range(1, 4):
        hub.publish("vps", sent(i, A, "45.95.147.10"))
    hub.publish("vps", sent(4, B, "45.95.147.10", password="admin"))
    looked = session(5)
    looked["detail"]["commands"] = ["uname -a"]  # got in, downloaded nothing
    hub.publish("vps", looked)
    mem.flush()
    recs = mem.trend_series(time.time() - DAY, time.time())["records"]
    totals = {k: sum(v) for k, v in recs.items() if k.startswith("dl:")}
    assert totals == {"dl:*": 4, "dl:root / xc3511": 3, "dl:root / admin": 1}


def test_made_up_logins_do_not_grow_the_counts(tmp_path, monkeypatch):
    monkeypatch.setattr("flensburg.console.memory.MAX_HOUR_LOGINS", 5)
    now = time.time() // 3600 * 3600 + 600
    mem = LongMemory(MemoryConfig(), tmp_path)
    for i in range(50):
        mem.observe({"ip": A, "t": now, "k": "session",
                     "d": {"logged_in": True, "accepted": ["root", f"p{i}"]}},
                    [("x", "dropper", "y")])
    keys = {k for _, k in mem.hours if k.startswith("dl:")}
    assert len(keys) <= 6 and "dl:(others)" in keys


def test_a_source_shows_the_servers_of_its_campaign(tmp_path):
    corr, mem = Correlator(86400), LongMemory(MemoryConfig(), tmp_path)
    hub, web = make_web(tmp_path, memory=mem, correlator=corr)
    hub.correlator, hub.memory = corr, mem
    for i, server in enumerate(("45.95.147.10", "45.95.147.11", "45.95.147.12"), 1):
        hub.publish("vps", sent(i, f"192.0.2.{i}", server))
    mem.flush()
    del corr.sources["192.0.2.1"]  # gone from the window, not from the memory
    corr.patterns = {k: p for k, p in corr.patterns.items() if p.key != "45.95.147.10"}
    for p in corr.patterns.values():
        p.members.discard("192.0.2.1")

    async def scenario():
        async with TestClient(TestServer(web.app())) as client:
            return await (await client.get("/api/source/192.0.2.3")).json()

    camp = asyncio.run(scenario())["campaign"]
    assert camp["sources"] == 3
    assert [s["host"] for s in camp["servers"]] == [
        "45.95.147.10", "45.95.147.11", "45.95.147.12"]
