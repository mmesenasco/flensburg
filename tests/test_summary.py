import asyncio
import io
import json

import pytest
from aiohttp.test_utils import TestClient, TestServer

from flensburg.archive import Archive
from flensburg.config import FeedConfig
from flensburg.feed import Feed, parse_window
from flensburg.pipeline import Pipeline, StreamSink
from flensburg.records import Record
from flensburg.summary import ScannerTable, Summarizer, is_public


def rec(pipeline, src="198.51.100.7", kind="syn", port=22, **detail):
    return Record(kind=kind, src_ip=src, proto="tcp", sensor="t",
                  seq=pipeline.sequencer.next(), dst_port=port, detail=detail)


def drain(pipeline):
    out = []
    while not pipeline.queue.empty():
        out.append(pipeline.queue.get_nowait())
    return out


def make(max_sources=1000, max_ports=64, emit=True):
    pipeline = Pipeline("t", 10_000, [])
    table = ScannerTable()
    summarizer = Summarizer(pipeline, 300, max_sources, max_ports, table, emit=emit)
    return pipeline, summarizer, table


def test_one_summary_per_source():
    pipeline, s, _ = make()
    for port in (22, 23, 22, 445):
        s.observe(rec(pipeline, port=port))
    s.observe(rec(pipeline, kind="payload", port=445, protocol="smb"))
    s.observe(rec(pipeline, kind="decoy", port=21, module="ftp"))
    s.observe(rec(pipeline, src="203.0.113.9", port=3389))
    assert s.close_window() == 2
    summaries = {r.src_ip: r for r in drain(pipeline)}
    a = summaries["198.51.100.7"].to_dict()
    assert a["kind"] == "summary" and a["proto"] == "tcp" and "dst_port" not in a
    d = a["detail"]
    assert d["counts"] == {"decoy": 1, "payload": 1, "syn": 4}
    assert d["ports"][:2] == [22, 445] and set(d["ports"]) == {21, 22, 23, 445}
    assert d["protocols"] == {"smb": 1} and d["decoy_modules"] == {"ftp": 1}
    assert d["ports_truncated"] is False
    assert d["window_end"] > d["window_start"]
    assert s.sources == {}  # the next window starts empty


def test_summaries_are_bounded():
    pipeline, s, _ = make(max_sources=2, max_ports=3)
    for port in range(1, 11):
        s.observe(rec(pipeline, port=port))
    for i in range(5):
        s.observe(rec(pipeline, src=f"192.0.2.{i}"))
    assert len(s.sources) == 2
    assert pipeline.counters["summary_sources_untracked"] == 4
    s.close_window()
    first = next(r for r in drain(pipeline) if r.src_ip == "198.51.100.7")
    assert len(first.detail["ports"]) == 3
    assert first.detail["ports_truncated"] is True and first.detail["ports_other_hits"] == 7


def test_summary_records_are_not_summarised():
    pipeline, s, _ = make()
    s.observe(Record(kind="summary", src_ip="198.51.100.7", proto="tcp", sensor="t", seq=1))
    assert s.sources == {}


def test_raw_mode_keeps_scanner_table_but_emits_nothing():
    pipeline, s, table = make(emit=False)
    s.observe(rec(pipeline, src="8.8.8.8"))
    assert s.sources == {} and len(table) == 1


def test_summary_mode_does_not_store_raw_records():
    out = io.StringIO()
    pipeline = Pipeline("t", 100, [StreamSink(out)], write_raw=False)
    s = Summarizer(pipeline, 300, 100, 64)
    pipeline.observers.append(s.observe)
    pipeline.process(rec(pipeline))
    assert out.getvalue() == "" and pipeline.counters["raw_not_stored"] == 1
    s.close_window()
    pipeline.drain()
    lines = out.getvalue().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["kind"] == "summary"


@pytest.mark.parametrize(("address", "public"), [
    ("198.51.100.7", False),  # documentation range
    ("8.8.8.8", True), ("10.0.0.1", False), ("127.0.0.1", False),
    ("2001:4860:4860::8888", True), ("::ffff:8.8.8.8", True), ("fe80::1", False),
    ("not-an-ip", False),
])
def test_is_public(address, public):
    assert is_public(address) is public


def test_scanner_table_window_prune_and_order():
    table = ScannerTable(max_entries=3)
    table.touch("8.8.8.8", 1000)
    table.touch("10.0.0.1", 1000)          # private: ignored
    table.touch("1.1.1.1", 2000)
    table.touch("2606:4700::1111", 2000)
    assert table.since(1500) == ["1.1.1.1", "2606:4700::1111"]
    table.touch("9.9.9.9", 2500)           # over the limit: the oldest goes
    assert "8.8.8.8" not in table.since(0)
    table.prune(2000 + 8 * 86400)
    assert len(table) == 0


def test_scanner_table_rebuild_from_archive(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    pipeline = Pipeline("t", 100, [archive])
    s = Summarizer(pipeline, 300, 100, 64)
    pipeline.observers.append(s.observe)
    pipeline.process(rec(pipeline, src="8.8.8.8"))
    s.close_window()
    pipeline.drain()
    archive.flush()
    import time
    table = ScannerTable()
    assert table.rebuild(archive, time.time()) == 1
    assert table.since(time.time() - 3600) == ["8.8.8.8"]


@pytest.mark.parametrize(("text", "seconds"), [
    ("30m", 1800), ("24h", 86400), ("7d", 604800), ("8d", None), ("0h", None),
    ("h", None), ("24x", None), ("-1h", None), ("9999999h", None),
])
def test_parse_window(text, seconds):
    assert parse_window(text) == seconds


def test_feed_summaries_and_scanners(tmp_path):
    archive = Archive(tmp_path, 7, 2**30)
    pipeline = Pipeline("t", 100, [archive])
    table = ScannerTable()
    s = Summarizer(pipeline, 300, 100, 64, table)
    pipeline.observers.append(s.observe)
    for src in ("8.8.8.8", "1.1.1.1", "192.168.1.5"):
        pipeline.process(rec(pipeline, src=src))
    s.close_window()
    pipeline.drain()
    cfg = FeedConfig.model_validate({"port": 8843, "tls_cert": "/c", "tls_key": "/k",
                                     "client_ca": "/ca"})
    feed = Feed(cfg, archive, pipeline, scanners=table)

    async def scenario():
        async with TestClient(TestServer(feed.app())) as client:
            r1 = await client.get("/v1/summaries?after=0")
            r2 = await client.get("/v1/scanners.txt")
            r3 = await client.get("/v1/scanners.txt?window=99d")
            r4 = await client.get("/v1/records?after=0")
            return (await r1.text(), r2.headers, await r2.text(), r3.status,
                    await r4.text())

    summaries, headers, scanners, bad, records = asyncio.run(scenario())
    kinds = [json.loads(x)["kind"] for x in summaries.splitlines()]
    assert kinds == ["summary"] * 3
    assert scanners == "1.1.1.1\n8.8.8.8\n" and headers["X-Flensburg-Count"] == "2"
    assert headers["Content-Type"].startswith("text/plain")
    assert bad == 400
    assert len(records.splitlines()) == 6  # raw and summaries together
