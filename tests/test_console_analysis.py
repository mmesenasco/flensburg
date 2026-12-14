import asyncio
import json
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import ev, make_web

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Analysis, Correlator
from flensburg.console.memory import DAY, LongMemory, daily_habit

NOW = 1_800_000_000.0


def payload(n, ip, text, port=80, **extra):
    return ev(n, ip=ip, k="payload", dp=port, t=NOW - 60, d={"protocol": "unknown",
                                                             "text": text}, **extra)


def test_campaigns_group_sources_sharing_patterns():
    c = Correlator(86400)
    n = 0
    for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        for text in ("dropper-a", "dropper-b"):
            n += 1
            c.observe(payload(n, ip, text), NOW)
    # Shares only one pattern with the group: not tied at two in common.
    c.observe(payload(50, "198.51.100.9", "dropper-a"), NOW)
    a = Analysis(c)
    memberships = a.campaign_input(3600, now=NOW)
    groups = a.describe_campaigns(Analysis.group_campaigns(memberships, 2))
    assert len(groups) == 1 and groups[0]["sources"] == 3
    assert {x["ip"] for x in groups[0]["nodes"]} == {"192.0.2.1", "192.0.2.2", "192.0.2.3"}
    assert len(groups[0]["edges"]) == 3 and groups[0]["edges"][0]["shared"] == 2
    assert groups[0]["patterns"][0]["kind"] == "payload"
    loose = Analysis.group_campaigns(memberships, 1)
    assert len(loose[0]["members"]) == 4


def test_port_matrix_finds_ports_scanned_together():
    sets = ([frozenset({37215, 52869})] * 6 + [frozenset({22, 80})] * 20
            + [frozenset({22, 443})] * 20 + [frozenset({80, 443})] * 20
            + [frozenset(range(1000, 1100))])
    out = Analysis.port_matrix(sets, top=10)
    assert out["sources"] == 67 and out["narrow_sources"] == 66
    pair = out["together"][0]
    assert (pair["a"], pair["b"]) == (37215, 52869) and pair["sources"] == 6
    i, j = out["ports"].index(22), out["ports"].index(80)
    assert out["matrix"][i][j] == 20 and out["matrix"][i][i] == 40


def test_undeclared_scanners():
    c = Correlator(86400)
    for k, port in enumerate(range(1, 60)):
        c.observe(ev(k, ip="203.0.113.5", k="syn", dp=port, t=NOW - 10,
                     g={"cc": "US", "asn": 64500, "org": "Scan Inc"}), NOW)
        c.observe(ev(1000 + k, ip="203.0.113.6", k="syn", dp=port, t=NOW - 10, rs="censys"),
                  NOW)
    out = Analysis(c).undeclared_scanners(3600, now=NOW)
    assert [s["ip"] for s in out["sources"]] == ["203.0.113.5"]
    assert out["sources"][0]["ports"] == 59 and out["sources"][0]["syn_share"] == 1.0


def test_daily_habit_and_rhythm(tmp_path):
    firsts = [d * DAY + 3 * 3600 + m * 60 for d, m in ((1, 0), (2, 5), (3, 10), (5, 2))]
    habit = daily_habit(firsts)
    assert habit["regular"] and habit["time_utc"] in ("03:04", "03:05") and habit["days"] == 4
    assert daily_habit([0, DAY + 40000, 2 * DAY + 10, 3 * DAY + 70000])["regular"] is False
    assert daily_habit([1, 2]) is None
    mem = LongMemory(MemoryConfig(), tmp_path)
    now = time.time()
    for k in range(3):
        mem.observe(ev(k, ip=f"192.0.2.{k}", t=now - 10, g={"cc": "NL", "asn": 1}), [])
    mem.flush()
    r = mem.rhythm("*", 7, now=now)
    weekday, hour = time.gmtime(now - 10).tm_wday, time.gmtime(now - 10).tm_hour
    assert r["records"][weekday][hour] == 3 and r["sources"][weekday][hour] == 3
    assert mem.rhythm("cc:NL", 7, now=now)["total"] == 3
    assert mem.rhythm("as:1", 7, now=now)["total"] == 3


def test_analysis_endpoints(tmp_path):
    mem = LongMemory(MemoryConfig(), tmp_path)
    corr = Correlator(86400)
    hub, web = make_web(tmp_path, memory=mem, correlator=corr)
    for k, ip in enumerate(("192.0.2.1", "192.0.2.2")):
        e = ev(k, ip=ip, k="payload", dp=37215, t=time.time() - 30,
               d={"protocol": "http", "path": "/ctrlt/DeviceUpgrade_1", "text": "x"},
               ex=["huawei-hg532"])
        mem.observe(e, corr.observe(e))
    mem.flush()

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            out = {}
            for name in ("campaigns", "ports", "scanners", "rhythm", "exploits"):
                r = await client.get(f"/api/analysis/{name}?w=3600")
                assert r.status == 200, (name, await r.text())
                out[name] = await r.json()
            out["bad"] = (await client.get("/api/analysis/rhythm?key=drop")).status
            return out

    out = asyncio.run(main())
    assert out["bad"] == 400
    hg = next(x for x in out["exploits"]["exploits"] if x["id"] == "huawei-hg532")
    assert hg["sources"] == 2 and hg["cves"][0]["id"] == "CVE-2017-17215"
    assert out["rhythm"]["total"] == 2
    json.dumps(out)
