import asyncio
import json
import time

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import NOW, ev, lines, make_web, rec

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.filters import Filters
from flensburg.console.memory import DAY, LongMemory
from flensburg.console.tags import describe, event_tags, verdict


def test_event_tags():
    assert event_tags({"k": "syn", "d": {}}, "masscan-like · TTL 64 …") == ["tool:masscan-like"]
    http = {"k": "payload", "d": {"user_agent": "Mozilla/5.0 zgrab/0.x"},
            "ex": ["huawei-hg532", "env-hunt"], "ix": {"dropper": True}}
    tags = event_tags(http)
    assert tags == ["tool:zgrab", "exploit:huawei-hg532", "probe:env-hunt", "activity:dropper",
                    "activity:payload"]
    ssh = {"k": "payload", "dx": {"id": "ssh", "fields": [["version", "SSH-2.0-Go"]]},
           "cr": [["ssh", "root", "x"]], "rs": "censys", "tor": 1, "cl": "AWS eu-west-1"}
    assert event_tags(ssh) == ["tool:go-ssh", "activity:login", "activity:payload",
                               "actor:censys", "network:tor", "network:cloud:aws"]
    assert describe("exploit:huawei-hg532")["intent"] == "malicious"
    assert describe("tool:go-ssh")["name"] == "Go SSH"
    assert describe("network:cloud:aws")["name"] == "Cloud: aws"


def test_verdict():
    assert verdict(["tool:zgrab"]) == "unknown"
    assert verdict(["activity:login"]) == "malicious"
    assert verdict(["actor:censys", "tool:zgrab"]) == "benign"
    assert verdict(["actor:censys", "exploit:log4shell"]) == "suspicious"
    assert verdict(["probe:env-hunt"]) == "unknown"
    assert verdict([], research="shodan") == "benign"


def test_tags_reach_events_profiles_and_filters(tmp_path):
    hub, _ = make_web(tmp_path)
    r = rec(1, ip="192.0.2.1", port=80, kind="payload")
    r["detail"] = {"protocol": "http", "path": "/", "user_agent": "python-requests/2.31"}
    hub.publish("vps", r)
    event = json.loads(hub.buffer[-1])
    assert "tool:python" in event["tg"]
    c = Correlator(86400)
    events = [ev(0, ip="192.0.2.1", tg=["tool:zgrab"]),
              ev(1, ip="192.0.2.1", tg=["activity:login"]),
              ev(2, ip="192.0.2.2", tg=["tool:zgrab", "actor:censys"]),
              ev(3, ip="192.0.2.3")]
    for e in events:
        c.observe(e, NOW)
    p = c.profile("192.0.2.1")
    assert p["verdict"] == "malicious" and {t["tag"] for t in p["tags"]} == {
        "tool:zgrab", "activity:login"}

    def ids(q):
        return [e["id"] for e in Filters.from_query({"w": "0", **q}).select(lines(*events),
                                                                           now=NOW)]
    assert ids({"vd": "malicious"}) == [0, 1]
    assert ids({"vd": "benign"}) == [2] and ids({"vd": "unknown"}) == [3]
    assert ids({"tag": "tool"}) == [0, 1, 2] and ids({"tag": "tool:zgrab"}) == [0, 1, 2]
    assert ids({"tag": "activity:login", "k": "syn"}) == [0, 1]


def test_trends(tmp_path):
    mem = LongMemory(MemoryConfig(), tmp_path)
    now = time.time()
    today = int(now // DAY)
    mem.started_day = today - 7
    n = 0
    for back in range(1, 7):
        for k in range(2):
            n += 1
            mem.observe(ev(n, ip=f"192.0.2.{k}", t=(today - back) * DAY + 3600,
                           tg=["exploit:huawei-hg532", "tool:zgrab"]), [])
    for k in range(9):
        n += 1
        mem.observe(ev(n, ip=f"198.51.100.{k}", t=now - 5, tg=["exploit:huawei-hg532"]), [])
    mem.flush()
    rows = {r["tag"]: r for r in mem.trends(now)}
    hg = rows["exploit:huawei-hg532"]
    assert hg["today"] == 9 and hg["baseline"] == 2 and hg["spike"]
    assert not rows["tool:zgrab"]["spike"] and rows["tool:zgrab"]["today"] == 0

    _, web = make_web(tmp_path, memory=mem)

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            t = await (await client.get("/api/trends")).json()
            info = await (await client.get("/api/tags?t=tool:zgrab")).json()
            return t, info

    t, info = asyncio.run(main())
    assert t["tags"][0]["tag"] == "exploit:huawei-hg532" and t["tags"][0]["name"]
    assert info["tags"]["tool:zgrab"]["name"] == "ZGrab" and "malicious" in info["verdicts"]
