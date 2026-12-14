import json
import time

from test_console_v2 import make_web, rec

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.intel import Kev
from flensburg.console.interest import assess, level
from flensburg.console.memory import DAY, LongMemory

NOW = 1_800_000_000.0


def test_levels_and_reasons(tmp_path):
    assert [level(p) for p in (-2, 0, 1, 2, 3, 4, 5, 9)] == [0, 0, 1, 1, 2, 2, 3, 3]
    kev = Kev(tmp_path)
    kev.entries = {"CVE-2017-17215": {"name": "x", "added": "2022-01-01", "ransomware": ""}}
    lvl, why = assess({"t": NOW, "k": "payload", "ex": ["huawei-hg532"],
                       "ix": {"dropper": True}}, kev=kev)
    assert lvl == 3 and why == ["exploit:huawei-hg532", "kev", "dropper"]
    assert assess({"t": NOW, "k": "syn", "rs": "modat"}) == (0, ["noise"])
    since = NOW - 5 * DAY
    assert assess({"t": NOW, "k": "syn"}, memory_since=since) == (1, ["new"])
    assert assess({"t": NOW, "k": "syn"}, first_seen=NOW - 9 * DAY, last_day=int(NOW // DAY) - 4,
                  memory_since=since) == (1, ["back:4"])
    # Without enough memory, nothing is "new".
    assert assess({"t": NOW, "k": "syn"}, memory_since=NOW - 3600) == (0, [])
    lvl, why = assess({"t": NOW, "k": "session", "d": {"commands": ["x"]}, "cr": [["t", "a", "b"]],
                       "tg": ["tool:busybox-bot"]}, targeted=True,
                      new_patterns=[("p", "commands")], groups=[("commands", 5)])
    assert lvl == 3 and why == ["login", "shell", "targeted", "newpattern:commands", "group:5",
                                "tool:busybox-bot"]
    assert assess({"t": NOW, "k": "syn", "tg": ["tool:masscan-like"]}) == (0, [])


def test_hub_marks_events(tmp_path):
    mem = LongMemory(MemoryConfig(), tmp_path)
    mem.started_day = int(time.time() // DAY) - 10
    corr = Correlator(86400)
    hub, _ = make_web(tmp_path)
    hub.correlator, hub.memory = corr, mem
    hub.publish("vps", rec(1, ip="192.0.2.1", port=22))
    first = json.loads(hub.buffer[-1])
    assert first["iv"] == 1 and first["why"] == ["new"] and first["np"] == 1
    hub.publish("vps", rec(2, ip="192.0.2.1", port=23))
    second = json.loads(hub.buffer[-1])
    assert second["np"] == 2 and "new" in second["why"]  # still within its first minutes
    assert mem.peek("192.0.2.1")[0] is not None
    r = rec(3, ip="192.0.2.2", port=37215, kind="payload")
    r["detail"] = {"protocol": "http", "path": "/ctrlt/DeviceUpgrade_1",
                   "data_b64": "UE9TVCAvY3RybHQvRGV2aWNlVXBncmFkZV8xIEhUVFAvMS4xDQoNCndnZXQgaHR0"
                               "cDovLzQ1Ljk1LjE0Ny4xMC94LnNoOyBzaCB4LnNo"}
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["iv"] == 3 and "exploit:huawei-hg532" in e["why"]
    assert any(w.startswith("newpattern:") for w in e["why"])


def test_tarpit_reasons():
    assert assess({"t": NOW, "k": "tarpit_exit", "d": {"duration_s": 30}}) == (0, [])
    assert assess({"t": NOW, "k": "tarpit_exit", "d": {"duration_s": 150.3}}) == (1, ["held:150"])
    assert assess({"t": NOW, "k": "tarpit_exit", "d": {"duration_s": 900}})[0] == 1
    assert assess({"t": NOW, "k": "tarpit_exit", "d": {"duration_s": 900}})[1] == ["held:900"]
    assert assess({"t": NOW, "k": "tarpit_enter"}, tarpit_visits=2) == (0, [])
    assert assess({"t": NOW, "k": "tarpit_enter"}, tarpit_visits=3) == (1, ["again:3"])


def test_hub_counts_tarpit_visits(tmp_path):
    hub, _ = make_web(tmp_path)
    for i in range(3):
        hub.publish("vps", rec(10 + i, ip="192.0.2.9", port=22, kind="tarpit_enter"))
    e = json.loads(hub.buffer[-1])
    assert e["why"] == ["again:3"]
