import asyncio
import json

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import make_web
from test_feed import call, make_feed

from flensburg.config import exposed_services, load_config
from flensburg.console.mirror import compare, resolve

SERVICES = {"listener": [80, 443], "tarpit/ssh": [22], "opencanary/telnet": [23]}


def test_compare():
    seen = {"found": True, "ports": [22, 80, 52022], "tags": ["honeypot"], "vulns": []}
    out = compare(SERVICES, 8843, seen)
    rows = {r["port"]: r for r in out["ports"]}
    assert rows[22]["seen"] and rows[22]["what"] == "tarpit/ssh"
    assert rows[52022] == {"port": 52022, "what": None, "seen": True, "exposed": False}
    assert rows[8843]["what"].startswith("feed") and not rows[8843]["seen"]
    assert out["share_seen"] == 40  # 2 of 5 exposed ports
    text = " ".join(out["notes"])
    assert "52022" in text and "honeypot" in text and "older" in text
    assert "nothing about this address" in compare(SERVICES, None, {"found": False})["notes"][0]
    assert compare(None, None, None)["share_seen"] is None


def test_resolve():
    assert asyncio.run(resolve("https://96.44.170.36:8843")) == "96.44.170.36"
    assert asyncio.run(resolve("not a url")) is None


def test_antenna_status_lists_services(tmp_path):
    feed = make_feed(tmp_path)
    feed.services = SERVICES
    status, _, body = call(feed, "GET", "/v1/status")
    data = json.loads(body)
    assert data["services"] == SERVICES and isinstance(data["feed_port"], int)


def test_exposed_services_from_config():
    cfg = load_config("examples/flensburg-vps.yaml")
    services = exposed_services(cfg)
    assert any(label.startswith("tarpit/") for label in services)
    assert all(ports == sorted(set(ports)) for ports in services.values())


class Lookups:
    class cfg:  # noqa: N801
        internetdb = True
        rdns = True
        ripestat = False

    urlhaus_key = None

    async def internetdb(self, session, ip):
        return {"found": True, "ports": [22, 9999], "tags": [], "vulns": ["CVE-2000-0001"]}


def test_mirror_endpoint(tmp_path):
    hub, web = make_web(tmp_path, cyberchef_url="https://chef.example/")
    hub.ioc.load_text("bad", "203.0.113.10\n")
    web.lookups = Lookups()
    web.sources = lambda: [{"name": "vps", "url": "https://203.0.113.10:8843",
                            "status": {"services": SERVICES, "feed_port": 8843}}]

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            first = await (await client.get("/api/mirror")).json()
            second = await (await client.get("/api/mirror")).json()
            status = await (await client.get("/api/status")).json()
            return first, second, status

    first, second, status = asyncio.run(main())
    a = first["antennas"][0]
    assert a["ip"] == "203.0.113.10" and a["listed"] == ["bad"]
    assert {r["port"] for r in a["ports"] if r["seen"] and not r["exposed"]} == {9999}
    assert any("in bad" in n for n in a["notes"]) and second["cached"]
    assert status["cyberchef"] == "https://chef.example/"
