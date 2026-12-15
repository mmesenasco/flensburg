import json

from test_console_v2 import make_web, rec

from flensburg.console.hub import CATEGORIES, category


def test_categories():
    assert category({"k": "syn"}) == "scan"
    assert category({"k": "syn", "rs": "censys"}) == "research"
    assert category({"k": "tarpit_exit"}) == "tarpit"
    assert category({"k": "payload"}) == "probe"
    assert category({"k": "decoy", "cr": [["ftp", "a", "b"]]}) == "login"
    assert category({"k": "session", "d": {"commands": ["sh"]},
                     "fm": [["family:mirai", "x"]]}) == "shell"
    assert category({"k": "payload", "ex": ["huawei-hg532"]}) == "exploit"
    assert category({"k": "payload", "fm": [["family:gh0st", "x"]]}) == "exploit"


def test_hub_counts_today(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.publish("vps", rec(1, port=22))
    hub.publish("vps", rec(2, port=22, kind="tarpit_enter"))
    e = json.loads(hub.buffer[-1])
    assert e["ct"] == "tarpit"
    assert set(hub.today) == set(CATEGORIES)
    assert hub.today["tarpit"] == 1 and sum(hub.today.values()) == 2
