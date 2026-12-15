import asyncio
import json

import pytest
from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import make_web, rec

from flensburg.console.watch import Entry, Watchlist, normalise


def test_normalise_and_match():
    assert normalise(" 192.0.2.7 ") == "192.0.2.7"
    assert normalise("198.51.100.9/24") == "198.51.100.0/24"
    assert normalise("2001:db8::1/128") == "2001:db8::1"
    with pytest.raises(ValueError):
        normalise("10.0.0.0/4")
    with pytest.raises(ValueError):
        normalise("not an address")
    wl = Watchlist()
    wl.load([Entry("192.0.2.7", "old attacker", 0.0), Entry("198.51.100.0/24", "net", 0.0)])
    assert wl.match("192.0.2.7").note == "old attacker"
    assert wl.match("198.51.100.200").address == "198.51.100.0/24"
    assert wl.match("203.0.113.1") is None and wl.match("2001:db8::5") is None


def test_alert_then_quiet_then_again():
    wl = Watchlist(repeat_s=600)
    wl.add("192.0.2.7", "old attacker")
    e = {"ip": "192.0.2.7", "t": 1000.0, "k": "syn", "dp": 22, "g": {"cc": "NL"}}
    a = wl.observe(e)
    assert a["level"] == "critical" and a["type"] == "watched" and e["wl"] == "old attacker"
    for i in range(3):
        assert wl.observe({"ip": "192.0.2.7", "t": 1100.0 + i, "k": "syn"}) is None
    again = wl.observe({"ip": "192.0.2.7", "t": 1700.0, "k": "syn"})
    assert again is not None and "3 more records" in again["detail"]
    assert wl.listing()[0]["records"] == 5
    assert wl.observe({"ip": "192.0.2.8", "t": 1000.0, "k": "syn"}) is None


def test_fixed_entries_stay():
    wl = Watchlist()
    wl.load([Entry("192.0.2.7", "", 0.0, fixed=True)])
    assert not wl.remove("192.0.2.7")
    with pytest.raises(ValueError):
        wl.add("192.0.2.7", "from the page")


def test_hub_and_api(tmp_path):
    hub, webapp = make_web(tmp_path)
    wl = Watchlist()
    hub.watchlist = wl
    webapp.watchlist = wl
    critical = []
    hub.on_critical = critical.append
    hub.publish("vps", rec(1, ip="203.0.113.50", port=23))
    changes = {"X-Requested-With": "flensburg"}

    async def scenario(client):
        bad = (await client.put("/api/watch", json={"address": "nope"}, headers=changes)).status
        added = await (await client.put("/api/watch", json={"address": "203.0.113.0/24",
                                                             "note": "test net"},
                                        headers=changes)).json()
        hub.publish("vps", rec(2, ip="203.0.113.50", port=23))
        listing = await (await client.get("/api/watch")).json()
        removed = (await client.delete("/api/watch?address=203.0.113.0/24",
                                       headers=changes)).status
        missing = (await client.delete("/api/watch?address=203.0.113.0/24",
                                       headers=changes)).status
        return bad, added, listing, removed, missing

    async def main():
        async with TestClient(TestServer(webapp.app())) as client:
            return await scenario(client)

    bad, added, listing, removed, missing = asyncio.run(main())
    assert bad == 400 and added["added"] == "203.0.113.0/24" and added["history"] == 1
    e = json.loads(hub.buffer[-1])
    assert e["wl"] == "test net" and e["iv"] == 3 and e["why"][0] == "watched"
    assert critical and critical[0]["ip"] == "203.0.113.50"
    assert listing["entries"][0]["records"] == 1
    assert removed == 200 and missing == 404
    assert hub.store.watched() == []
