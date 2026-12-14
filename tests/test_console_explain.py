import asyncio
import json

import pytest
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from test_console_v2 import NOW, FakeResponse, cfg, ev, lines, make_archive, make_web, rec

from flensburg.console.config import IntelConfig, LookupConfig
from flensburg.console.filters import Filters
from flensburg.console.knowledge import CATEGORIES, SCANNERS, TCP_HINTS, scanner_cards
from flensburg.console.lookup import LookupError_, Lookups, parse_urlhaus
from flensburg.console.networks import PROVIDERS, CloudRanges, RangeTable, TorExits
from flensburg.console.scanners import ResearchScanners, parse_info

NFT = """# Modat (modat.io)
# User-Agent: Mozilla/5.0 (compatible; ModatScanner/1.0; +https://modat.io/)
# PTR: Mix of generic/no PTR and ones that end with scanner.modat.io
# Source: Filtered from https://scanner.modat.io/ipv4.txt

define modat_v4 = {
\t31.14.32.4/30,
}
# not part of the header
"""


def test_scanner_info_from_the_collection(tmp_path):
    data = make_archive({"internet-scanners-main/modat.nft": NFT,
                         "internet-scanners-main/inactive/old.nft": "# Old (old.example)\n",
                         "internet-scanners-main/cidr/modat_v4.txt": "31.14.32.4/30\n"})
    info = parse_info(data)
    assert set(info) == {"modat"}
    assert info["modat"]["title"] == "Modat (modat.io)"
    assert info["modat"]["site"] == "https://modat.io"
    assert info["modat"]["notes"] == [
        "User-Agent: Mozilla/5.0 (compatible; ModatScanner/1.0; +https://modat.io/)",
        "PTR: Mix of generic/no PTR and ones that end with scanner.modat.io"]
    cards = scanner_cards(info)
    assert cards["modat"]["category"] == "Device search engine" and cards["modat"]["about"]
    assert cards["shadowserver"]["title"] == "shadowserver"  # known here, not in this archive
    rs = ResearchScanners(cfg(tmp_path).research, tmp_path)
    assert rs.info == {}


def test_knowledge_is_consistent():
    assert all(cat in CATEGORIES for cat, _ in SCANNERS.values())
    # The page matches hints against the start of the TCP pattern labels.
    from flensburg.console.correlate import tcp_fingerprint
    label = tcp_fingerprint({"ttl": 240, "window": 1024, "tcp_options": ""})[1]
    assert any(label.startswith(h) for h in TCP_HINTS)


def test_range_table_prefers_the_narrowest():
    t = RangeTable()
    t.load([("3.0.0.0/8", "AWS"), ("3.5.140.0/22", "AWS ap-northeast-2"),
            ("2600:1f00::/24", "AWS v6"), ("2600:1f14::/35", "AWS us-west-2"), ("bad", "x")])
    assert t.match("3.5.141.1") == "AWS ap-northeast-2"
    assert t.match("3.200.0.1") == "AWS"
    assert t.match("2600:1f14::1") == "AWS us-west-2"
    assert t.match("4.0.0.1") is None and t.match("nonsense") is None


def test_provider_parsers():
    aws = json.dumps({"prefixes": [
        {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"},
        {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "EC2"}],
        "ipv6_prefixes": [{"ipv6_prefix": "2600:1f14::/35", "region": "us-west-2"}]}).encode()
    assert PROVIDERS["aws"][1](aws) == [("3.5.140.0/22", "AWS ap-northeast-2"),
                                        ("2600:1f14::/35", "AWS us-west-2")]
    gcp = json.dumps({"prefixes": [{"ipv4Prefix": "34.80.0.0/15", "scope": "asia-east1"},
                                   {"ipv6Prefix": "2600:1900::/35", "scope": "global"}]})
    assert PROVIDERS["gcp"][1](gcp.encode())[0] == ("34.80.0.0/15", "Google Cloud asia-east1")
    oracle = json.dumps({"regions": [{"region": "eu-milan-1", "cidrs": [
        {"cidr": "141.144.192.0/19", "tags": ["OCI"]}], "ipv6_cidrs": []}]})
    assert PROVIDERS["oracle"][1](oracle.encode()) == [("141.144.192.0/19",
                                                         "Oracle Cloud eu-milan-1")]
    feed = b"# comment\n5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n"
    assert PROVIDERS["digitalocean"][1](feed) == [("5.101.96.0/21",
                                                   "DigitalOcean Amsterdam, NL")]


class Downloads:
    def __init__(self, files):
        self.files = files

    def get(self, url, **kwargs):
        body = self.files.get(url)
        return Stream(200 if body is not None else 503, body or b"")


class Stream(FakeResponse):
    @property
    def content(self):
        body = self.body

        class Content:
            async def iter_chunked(self, n):
                yield body
        return Content()


def test_cloud_and_tor_downloads(tmp_path):
    cloud = CloudRanges(tmp_path, ["digitalocean", "aws"])
    tor = TorExits(tmp_path)
    files = {PROVIDERS["digitalocean"][0]: b"5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
             TorExits.URL: b"185.220.101.1\n185.220.101.2\nnot-an-ip\n"}
    asyncio.run(cloud.fetch(Downloads(files)))
    asyncio.run(tor.fetch(Downloads(files)))
    assert cloud.match("5.101.97.1") == "DigitalOcean Amsterdam, NL"
    assert "aws" in cloud.errors and cloud.status()["providers"]["digitalocean"] == 1
    assert tor.match("185.220.101.2") and not tor.match("185.220.101.3")
    # The next start reads the copies kept on disk.
    again = CloudRanges(tmp_path, ["digitalocean"])
    again.load_cache()
    assert again.match("5.101.97.1")
    with pytest.raises(ValidationError):
        IntelConfig(cloud=["aws", "azure"])


def test_enrichment_and_network_filter(tmp_path):
    hub, web = make_web(tmp_path)
    hub.cloud = CloudRanges(tmp_path, ["digitalocean"])
    hub.cloud.entries["digitalocean"] = [("198.51.100.0/24", "DigitalOcean Amsterdam, NL")]
    hub.cloud._rebuild()
    hub.tor = TorExits(tmp_path)
    hub.tor.load(b"203.0.113.9\n")
    hub.publish("vps", rec(1, ip="198.51.100.7"))
    hub.publish("vps", rec(2, ip="203.0.113.9"))
    a, b = (json.loads(x) for x in list(hub.buffer)[-2:])
    assert a["cl"] == "DigitalOcean Amsterdam, NL" and "tor" not in a
    assert b["tor"] == 1 and "cl" not in b
    events = [ev(0, ip="198.51.100.7", cl="DigitalOcean"), ev(1, ip="203.0.113.9", tor=1),
              ev(2, ip="192.0.2.1")]

    def ids(q):
        return [e["id"] for e in Filters.from_query({"w": "0", **q}).select(lines(*events),
                                                                           now=NOW)]
    assert ids({"net": "cloud"}) == [0] and ids({"net": "nocloud"}) == [1, 2]
    assert ids({"net": "tor"}) == [1]


URLHAUS = {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/x/",
           "host": "203.0.113.5", "firstseen": "2026-12-01 10:00:00 UTC", "url_count": "2",
           "urls": [{"url": "http://203.0.113.5/bins/x86", "url_status": "online",
                     "threat": "malware_download", "tags": ["elf", "mirai"],
                     "date_added": "2026-12-01"},
                    {"url": "http://203.0.113.5/bins/arm", "url_status": "offline",
                     "threat": "malware_download", "tags": ["elf"]}]}


class PostSession:
    def __init__(self, status, body):
        self.status, self.body, self.calls = status, body, []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(self.status, self.body)


def test_urlhaus(tmp_path):
    out = parse_urlhaus(URLHAUS)
    assert out["found"] and out["online"] == 1 and out["url_count"] == 2
    assert out["threats"] == ["malware_download"] and out["tags"] == ["elf", "mirai"]
    assert parse_urlhaus({"query_status": "no_results"})["found"] is False
    with pytest.raises(LookupError_):
        parse_urlhaus({"query_status": "invalid_host"})
    with pytest.raises(LookupError_, match="Auth-Key"):
        asyncio.run(Lookups(LookupConfig()).urlhaus(PostSession(200, URLHAUS), "x.example"))
    key = tmp_path / "key"
    key.write_text("secret\n")
    lk = Lookups(LookupConfig(urlhaus_key_file=key))
    session = PostSession(200, URLHAUS)
    first = asyncio.run(lk.urlhaus(session, "203.0.113.5"))
    second = asyncio.run(lk.urlhaus(session, "203.0.113.5"))
    assert first["found"] and second["cached"] and len(session.calls) == 1
    assert session.calls[0][1]["headers"]["Auth-Key"] == "secret"
    assert session.calls[0][1]["data"] == {"host": "203.0.113.5"}
    with pytest.raises(LookupError_):
        asyncio.run(lk.urlhaus(session, "not a host!"))
    with pytest.raises(LookupError_, match="refused"):
        asyncio.run(Lookups(LookupConfig(urlhaus_key_file=key)).urlhaus(
            PostSession(401, {}), "x.example"))


def test_knowledge_endpoint(tmp_path):
    hub, web = make_web(tmp_path)

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await (await client.get("/api/knowledge")).json()

    k = asyncio.run(main())
    assert k["scanners"]["censys"]["category"] == "Device search engine"
    assert set(k) == {"scanners", "kinds", "tcp_hints", "lists", "badges"}
