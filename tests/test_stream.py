import asyncio
import json

from aiohttp.test_utils import TestClient, TestServer

from flensburg.archive import Archive
from flensburg.config import FeedConfig
from flensburg.feed import Feed
from flensburg.pipeline import Pipeline
from flensburg.recent import RecentRecords
from flensburg.records import Record


def setup(tmp_path, buffer=1000, max_streams=8):
    archive = Archive(tmp_path / "a", 7, 2**30)
    pipeline = Pipeline("t", 1000, [archive])
    recent = RecentRecords(buffer)
    pipeline.on_written.append(recent.add)
    cfg = FeedConfig.model_validate({"port": 8843, "tls_cert": "/c", "tls_key": "/k",
                                     "client_ca": "/ca", "max_streams": max_streams})
    return archive, pipeline, Feed(cfg, archive, pipeline, recent=recent)


def add(pipeline, count, kind="syn"):
    for _ in range(count):
        pipeline.process(Record(kind=kind, src_ip="198.51.100.7", proto="tcp", sensor="t",
                                seq=pipeline.sequencer.next(), dst_port=22))


async def read_events(resp, count, timeout=5.0):
    """Parse SSE events until ``count`` record or gap events arrived."""
    events, current = [], {}
    async def loop():
        async for raw in resp.content:
            line = raw.decode().rstrip("\n")
            if not line:
                if current.get("event") in ("record", "gap"):
                    events.append(dict(current))
                    if len(events) >= count:
                        return
                current.clear()
                continue
            if line.startswith(":"):
                continue
            key, _, value = line.partition(": ")
            current[key] = value
    await asyncio.wait_for(loop(), timeout)
    return events


def run(feed, scenario):
    async def main():
        async with TestClient(TestServer(feed.app())) as client:
            return await scenario(client)
    return asyncio.run(main())


def test_backlog_then_live(tmp_path):
    _, pipeline, feed = setup(tmp_path)
    add(pipeline, 3)

    async def scenario(client):
        resp = await client.get("/v1/stream?after=1")
        assert resp.headers["Content-Type"] == "text/event-stream"
        backlog = await read_events(resp, 2)
        add(pipeline, 2)
        live = await read_events(resp, 2)
        resp.close()
        return backlog, live

    backlog, live = run(feed, scenario)
    assert [e["id"] for e in backlog] == ["2", "3"]
    assert [e["id"] for e in live] == ["4", "5"]
    assert json.loads(live[0]["data"])["seq"] == 4


def test_default_starts_with_new_records_only(tmp_path):
    _, pipeline, feed = setup(tmp_path)
    add(pipeline, 5)

    async def scenario(client):
        resp = await client.get("/v1/stream")
        await asyncio.sleep(0.2)
        add(pipeline, 1)
        events = await read_events(resp, 1)
        resp.close()
        return events

    assert [e["id"] for e in run(feed, scenario)] == ["6"]


def test_last_event_id_resumes(tmp_path):
    _, pipeline, feed = setup(tmp_path)
    add(pipeline, 4)

    async def scenario(client):
        resp = await client.get("/v1/stream", headers={"Last-Event-ID": "2"})
        events = await read_events(resp, 2)
        resp.close()
        return events

    assert [e["id"] for e in run(feed, scenario)] == ["3", "4"]


def test_summaries_only(tmp_path):
    _, pipeline, feed = setup(tmp_path)
    add(pipeline, 3)
    add(pipeline, 1, kind="summary")

    async def scenario(client):
        resp = await client.get("/v1/stream?after=0&kinds=summary")
        first = await read_events(resp, 1)
        add(pipeline, 5)
        add(pipeline, 1, kind="summary")
        second = await read_events(resp, 1)
        resp.close()
        return first, second

    first, second = run(feed, scenario)
    assert first[0]["id"] == "4" and second[0]["id"] == "10"


def test_falls_back_to_the_archive(tmp_path):
    archive = Archive(tmp_path / "a", 7, 2**30)
    pipeline = Pipeline("t", 1000, [archive])
    recent = RecentRecords(5)  # smaller than the backlog
    pipeline.on_written.append(recent.add)
    cfg = FeedConfig.model_validate({"port": 8843, "tls_cert": "/c", "tls_key": "/k",
                                     "client_ca": "/ca"})
    feed = Feed(cfg, archive, pipeline, recent=recent)
    add(pipeline, 30)

    async def scenario(client):
        resp = await client.get("/v1/stream?after=0")
        events = await read_events(resp, 30)
        resp.close()
        return events

    assert [int(e["id"]) for e in run(feed, scenario)] == list(range(1, 31))


def test_stream_limits_and_validation(tmp_path):
    _, _, feed = setup(tmp_path, max_streams=1)

    async def scenario(client):
        first = await client.get("/v1/stream")
        second = await client.get("/v1/stream")
        bad = [await client.get(path) for path in
               ("/v1/stream?after=x", "/v1/stream?kinds=syn", "/v1/stream?foo=1")]
        statuses = [second.status] + [r.status for r in bad]
        first.close()
        return statuses

    assert run(feed, scenario) == [503, 400, 400, 400]
