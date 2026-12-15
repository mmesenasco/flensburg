import asyncio
import base64
import json

import pytest
from aiohttp.test_utils import TestClient, TestServer

from flensburg.archive import Archive
from flensburg.config import ConfigError, FeedConfig
from flensburg.console.config import ConsoleConfig, load_console_config
from flensburg.console.geo import Geo
from flensburg.console.hub import Hub, short_detail
from flensburg.console.ingest import AntennaClient, SseParser
from flensburg.console.ioc import IocStore, parse_feed
from flensburg.console.web import ConsoleWeb, hash_password, load_users, verify_password
from flensburg.feed import Feed, build_ssl_context
from flensburg.pipeline import Pipeline
from flensburg.recent import RecentRecords
from flensburg.records import Record


def console_cfg(tmp_path, **extra):
    for name in ("ca.crt", "c.crt", "c.key"):
        (tmp_path / name).write_text("x")
    data = {
        "antennas": [{"name": "vps", "url": "https://198.51.100.1:8843",
                      "ca_file": str(tmp_path / "ca.crt"), "client_cert": str(tmp_path / "c.crt"),
                      "client_key": str(tmp_path / "c.key")}],
        "data_dir": str(tmp_path / "data"),
    }
    data.update(extra)
    return ConsoleConfig.model_validate(data)


# -- configuration --------------------------------------------------------------------------

def test_config_defaults(tmp_path):
    cfg = console_cfg(tmp_path)
    assert [f.name for f in cfg.ioc.all_feeds()] == ["feodo", "spamhaus-drop", "ipsum"]
    assert cfg.web.port == 8080 and cfg.geo.download == "dbip"


@pytest.mark.parametrize("antenna, message", [
    ({"url": "http://198.51.100.1:8843"}, "https"),
    ({"client_key": None}, "go together"),
    ({"client_cert": None, "client_key": None}, "token_file"),
    ({"lat": 10.0}, "lat and lon"),
    ({"name": "bad name"}, "letters"),
])
def test_config_rejects(tmp_path, antenna, message):
    cfg = console_cfg(tmp_path).model_dump(mode="json")
    cfg["antennas"][0].update(antenna)
    cfg["antennas"][0] = {k: v for k, v in cfg["antennas"][0].items() if v is not None}
    with pytest.raises(ValueError, match=message):
        ConsoleConfig.model_validate(cfg)


def test_config_file(tmp_path):
    path = tmp_path / "console.yaml"
    path.write_text("antennas: []\n")
    with pytest.raises(ConfigError, match="antennas"):
        load_console_config(path)
    path.write_text("antennas: 1\nunknown: 2\n")
    with pytest.raises(ConfigError, match="unknown"):
        load_console_config(path)


def test_example_config_is_valid():
    cfg = load_console_config("examples/console.yaml")
    assert cfg.antennas[0].name


def test_ioc_presets_and_duplicates(tmp_path):
    with pytest.raises(ValueError, match="unknown preset"):
        console_cfg(tmp_path, ioc={"presets": ["nope"]})
    with pytest.raises(ValueError, match="unique"):
        console_cfg(tmp_path, ioc={"feeds": [{"name": "feodo", "url": "https://x.example/l"}]})


# -- IoC lists ------------------------------------------------------------------------------

def test_parse_lines_and_match(tmp_path):
    cfg = console_cfg(tmp_path, ioc={"presets": [], "feeds": [
        {"name": "a", "url": "https://x.example/a"},
        {"name": "b", "url": "https://x.example/b", "format": "spamhaus-json"}]})
    store = IocStore(cfg.ioc.all_feeds(), 1000)
    store.load_text("a", "# comment\n198.51.100.7\n203.0.113.0/25 ; note\n2001:db8::/32\n"
                         "garbage\n192.0.2.1,extra\n")
    store.load_text("b", '{"cidr":"203.0.113.64/26","sblid":"x"}\n'
                         '{"type":"metadata","records":1}\n')
    assert store.match("198.51.100.7") == ["a"]
    assert store.match("203.0.113.100") == ["a", "b"]
    assert store.match("203.0.113.200") == []
    assert store.match("192.0.2.1") == ["a"]
    assert store.match("2001:db8::1") == ["a"]
    assert store.match("not-an-ip") == []
    assert {s["name"]: s["entries"] for s in store.status()} == {"a": 4, "b": 1}
    with pytest.raises(ValueError, match="max_entries"):
        IocStore(cfg.ioc.all_feeds(), 1).load_text("a", "192.0.2.1\n192.0.2.2\n")


def test_parse_merges_overlaps():
    _, ranges, _, _ = parse_feed("10.0.0.0/24\n10.0.0.128/25\n10.0.1.0/24\n", "lines")
    store_ranges = sorted(ranges)
    assert len(store_ranges) == 3
    from flensburg.console.ioc import merge_ranges
    starts, ends = merge_ranges(store_ranges)
    assert len(starts) == 1 and ends[0] - starts[0] == 511


def test_due_and_retry(tmp_path):
    cfg = console_cfg(tmp_path, ioc={"presets": ["feodo"]})
    store = IocStore(cfg.ioc.all_feeds(), 1000)
    assert store.due(now=0) == ["feodo"]
    store.load_text("feodo", "192.0.2.1\n")
    updated = store.states["feodo"].updated
    assert store.due(now=updated + 60) == []
    assert store.due(now=updated + 3601) == ["feodo"]
    store.states["feodo"].retry_at = updated + 7200
    assert store.due(now=updated + 3601) == []


# -- enrichment -----------------------------------------------------------------------------

class FakeGeo:
    ready = True

    def lookup(self, ip):
        return {"cc": "NL", "country": "Netherlands", "lat": 52.4, "lon": 4.9} if ip else None


def make_hub(tmp_path, buffer=100):
    cfg = console_cfg(tmp_path, ioc={"presets": [], "feeds": [
        {"name": "bad", "url": "https://x.example/a"}]})
    store = IocStore(cfg.ioc.all_feeds(), 1000)
    store.load_text("bad", "198.51.100.7\n")
    return Hub(FakeGeo(), store, buffer)


def rec(seq, kind="syn", ip="198.51.100.7", **detail):
    return {"schema": "flensburg/1", "seq": seq, "ts": "2026-12-13T10:00:00.000Z",
            "sensor": "s", "kind": kind, "src_ip": ip, "src_port": 40000, "dst_port": 22,
            "proto": "tcp", "detail": detail}


def test_enrich_and_buffer(tmp_path):
    hub = make_hub(tmp_path, buffer=2)
    sub = hub.subscribe()
    hub.publish("vps", rec(1))
    hub.publish("vps", rec(2, ip="192.0.2.9"))
    hub.publish("vps", rec(3, kind="payload", protocol="http", path="/.env"))
    first = json.loads(sub.queue.get_nowait()[1])
    assert first["i"] == ["bad"] and first["g"]["cc"] == "NL" and first["dp"] == 22
    assert "i" not in json.loads(sub.queue.get_nowait()[1])
    assert len(hub.backlog(10)) == 2 and hub.total == 3
    assert json.loads(hub.backlog(1)[0])["x"] == "http /.env"


def test_short_detail():
    assert short_detail({"kind": "decoy", "detail": {"module": "ssh", "logtype": 4002}}) \
        == "ssh login attempt"
    assert short_detail({"kind": "tarpit_exit", "detail": {"style": "ssh", "duration_s": 12}}) \
        == "ssh 12s"
    assert short_detail({"kind": "summary", "detail": {"counts": {"syn": 3, "payload": 1}}}) \
        == "payload:1 syn:3"


def test_geo_without_database(tmp_path):
    cfg = console_cfg(tmp_path)
    geo = Geo(cfg.geo, tmp_path)
    assert geo.open() is False and geo.lookup("192.0.2.1") is None and geo.stale()


def test_geo_lookup_shape(tmp_path):
    cfg = console_cfg(tmp_path)
    geo = Geo(cfg.geo, tmp_path)

    class Reader:
        def get(self, ip):
            return {"country": {"iso_code": "DE", "names": {"en": "Germany"}},
                    "city": {"names": {"en": "Flensburg"}},
                    "location": {"latitude": 54.7833, "longitude": 9.4333}}

    geo._city = Reader()
    assert geo.lookup("192.0.2.1") == {"cc": "DE", "country": "Germany", "city": "Flensburg",
                                       "lat": 54.783, "lon": 9.433}


# -- SSE parsing ----------------------------------------------------------------------------

def test_sse_parser():
    p = SseParser()
    out = [p.feed_line(x) for x in
           ["retry: 5000", "", ": keepalive", "id: 7", "event: record", 'data: {"a":1}', "",
            "event: gap", "data: x", "data: y", ""]]
    events = [e for e in out if e]
    assert events == [("record", '{"a":1}', "7"), ("gap", "x\ny", "7")]


# -- web ------------------------------------------------------------------------------------

def test_passwords(tmp_path):
    stored = hash_password("correct horse battery")
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("x", "garbage")
    path = tmp_path / "users"
    path.write_text(f"# admins\nana:{stored}\n")
    assert load_users(path) == {"ana": stored}


def _sse_batches(text):
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: [")]


def test_web_pages_auth_and_stream(tmp_path):
    hub = make_hub(tmp_path)
    for i in range(1, 4):
        hub.publish("vps", rec(i))
    users = {"ana": hash_password("correct horse battery")}
    console = ConsoleWeb(hub, title="Test <console>", max_clients=1, max_rate=100, users=users,
                         status=lambda: {"antennas": []})
    good = {"Authorization": "Basic " + base64.b64encode(b"ana:correct horse battery").decode()}

    async def scenario(client):
        out = {}
        out["anon"] = (await client.get("/")).status
        out["health"] = (await client.get("/healthz")).status
        page = await client.get("/", headers=good)
        out["page"] = await page.text()
        out["csp"] = page.headers["Content-Security-Policy"]
        out["js"] = (await client.get("/static/app.js", headers=good)).status
        out["status"] = await (await client.get("/api/status", headers=good)).json()
        resp = await client.get("/api/stream?backlog=10&after=1", headers=good)
        busy = await client.get("/api/stream", headers=good)
        out["busy"] = busy.status
        chunk = await asyncio.wait_for(resp.content.readuntil(b"]\n\n"), 5)
        hub.publish("vps", rec(9))
        live = await asyncio.wait_for(resp.content.readuntil(b"]\n\n"), 5)
        out["batches"] = _sse_batches(chunk.decode()) + _sse_batches(live.decode())
        resp.close()
        return out

    async def main():
        async with TestClient(TestServer(console.app())) as client:
            return await scenario(client)

    out = asyncio.run(main())
    assert out["anon"] == 401 and out["health"] == 200 and out["js"] == 200
    assert "Test &lt;console&gt;" in out["page"] and "<console>" not in out["page"]
    assert '/static/app.js?v=' in out["page"] and '/static/app.css?v=' in out["page"]
    assert "script-src" not in out["csp"] and "default-src 'self'" in out["csp"]
    assert out["status"]["total"] == 3 and out["status"]["title"] == "Test <console>"
    assert out["busy"] == 503
    assert [e["seq"] for batch in out["batches"] for e in batch] == [2, 3, 9]


# -- from a real antenna feed to the hub ----------------------------------------------------

def test_end_to_end_over_mutual_tls(tmp_path, pki):
    archive = Archive(tmp_path / "a", 7, 2**30)
    pipeline = Pipeline("t", 1000, [archive])
    recent = RecentRecords(1000)
    pipeline.on_written.append(recent.add)
    feed_cfg = FeedConfig.model_validate({
        "host": "127.0.0.1", "port": 8843, "tls_cert": str(pki / "server.crt"),
        "tls_key": str(pki / "server.key"), "client_ca": str(pki / "ca.crt")})
    feed = Feed(feed_cfg, archive, pipeline, recent=recent)
    for _ in range(5):
        pipeline.process(Record(kind="syn", src_ip="198.51.100.7", proto="tcp", sensor="t",
                                seq=pipeline.sequencer.next(), dst_port=23))

    async def scenario():
        server = TestServer(feed.app(), host="127.0.0.1")
        await server.start_server(ssl=build_ssl_context(feed_cfg))
        cfg = console_cfg(tmp_path)
        src = cfg.antennas[0].model_copy(update={
            "url": f"https://127.0.0.1:{server.port}", "ca_file": pki / "ca.crt",
            "client_cert": pki / "client.crt", "client_key": pki / "client.key", "backlog": 3})
        hub = make_hub(tmp_path)
        client = AntennaClient(src, hub.publish, hub.gap)
        import aiohttp
        async with aiohttp.ClientSession() as session:
            task = asyncio.create_task(client.run(session))
            for _ in range(100):
                if hub.total >= 3:
                    break
                await asyncio.sleep(0.05)
            pipeline.process(Record(kind="syn", src_ip="192.0.2.9", proto="tcp", sensor="t",
                                    seq=pipeline.sequencer.next(), dst_port=80))
            for _ in range(100):
                if hub.total >= 4:
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await server.close()
        return hub, client

    hub, client = asyncio.run(scenario())
    events = [json.loads(x) for x in hub.backlog(10)]
    assert [e["seq"] for e in events] == [3, 4, 5, 6]
    assert events[0]["i"] == ["bad"] and "i" not in events[-1]
    assert client.last_seq == 6 and client.records == 4
