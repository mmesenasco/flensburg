from flensburg.console.alerts import Alerts
from flensburg.console.config import AlertConfig

T = 1_800_000_000.0


def test_quiet_listed_sources_go_to_the_hourly_digest():
    a = Alerts(AlertConfig(warmup_min=0), 86400)
    assert a.observe({"t": T, "ip": "192.0.2.1", "i": ["ipsum"], "k": "syn"}, T) == []
    loud = a.observe(
        {"t": T + 1, "ip": "192.0.2.2", "i": ["feodo"], "k": "payload", "iv": 2}, T + 1
    )
    assert [x["type"] for x in loud] == ["new_listed_source"]
    a.observe({"t": T + 2, "ip": "192.0.2.3", "i": ["ipsum"], "k": "syn"}, T + 2)
    out = a.observe({"t": T + 3600, "ip": "198.51.100.1", "k": "syn"}, T + 3600)
    assert [x["type"] for x in out] == ["listed_digest"]
    assert out[0]["title"].startswith("2 new sources") and "ipsum 2" in out[0]["detail"]


def test_level_zero_alerts_on_every_listed_source():
    a = Alerts(AlertConfig(warmup_min=0, new_listed_min_level=0), 86400)
    out = a.observe({"t": T, "ip": "192.0.2.1", "i": ["ipsum"], "k": "syn"}, T)
    assert [x["type"] for x in out] == ["new_listed_source"]
