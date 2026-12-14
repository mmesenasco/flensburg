import asyncio
import json

import pytest
from test_console_v2 import FakeResponse

from flensburg.console.config import LookupConfig
from flensburg.console.intel import Epss
from flensburg.console.lookup import LookupError_, Lookups, parse_prefix_overview

ANSWERS = {
    "prefix-overview": {"data": {"resource": "198.51.100.0/24", "announced": True,
                                 "asns": [{"asn": 64500, "holder": "EXAMPLE-AS"}],
                                 "block": {"desc": "TEST-NET-2"}}},
    "abuse-contact-finder": {"data": {"abuse_contacts": ["abuse@example.net"]}},
    "routing-status": {"data": {"first_seen": {"time": "2026-12-01T00:00:00"},
                                "visibility": {"v4": {"ris_peers_seeing": 300,
                                                      "total_ris_peers": 330}}}},
    "rpki-validation": {"data": {"status": "invalid"}},
}


class Session:
    def __init__(self):
        self.calls = []

    def get(self, url, params=None, **kwargs):
        name = url.split("/data/")[1].split("/")[0]
        self.calls.append((name, params))
        return FakeResponse(200, ANSWERS[name])


def test_ripestat():
    lk = Lookups(LookupConfig())
    session = Session()
    out = asyncio.run(lk.ripestat(session, "8.8.8.8"))
    assert out["prefix"] == "198.51.100.0/24" and out["asn"] == 64500
    assert out["abuse"] == ["abuse@example.net"] and out["rpki"] == "invalid"
    assert out["first_seen"] == "2026-12-01T00:00:00" and out["visibility"] == 91
    rpki = next(p for n, p in session.calls if n == "rpki-validation")
    assert rpki["resource"] == "AS64500" and rpki["prefix"] == "198.51.100.0/24"
    assert all(p["sourceapp"] == "flensburg-console" for _, p in session.calls)
    again = asyncio.run(lk.ripestat(session, "8.8.8.8"))
    assert again["cached"] and len(session.calls) == 4
    assert parse_prefix_overview({"announced": False})["prefix"] is None
    with pytest.raises(LookupError_, match="switched off"):
        asyncio.run(Lookups(LookupConfig(ripestat=False)).ripestat(session, "8.8.8.8"))
    with pytest.raises(LookupError_, match="public"):
        asyncio.run(Lookups(LookupConfig()).ripestat(session, "10.0.0.1"))


def test_epss(tmp_path):
    e = Epss(tmp_path)
    assert "CVE-2017-17215" in e.cves and e.due(now=0)
    e.load(json.dumps({"data": [{"cve": "CVE-2017-17215", "epss": "0.97", "percentile":
                                 "0.999", "date": "2026-12-14"}, {"bad": 1}]}).encode())
    assert e.get("CVE-2017-17215") == {"epss": 0.97, "percentile": 0.999, "date": "2026-12-14"}
    assert not e.due(now=e.updated + 10)
