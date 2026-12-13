import asyncio
import socket

import pytest

from flensburg.config import TarpitConfig, TarpitStyle
from flensburg.pipeline import Pipeline
from flensburg.summary import Summarizer
from flensburg.tarpit import Bandwidth, TarpitError, Tarpits, chunk, opening


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def drain(pipeline):
    out = []
    while not pipeline.queue.empty():
        out.append(pipeline.queue.get_nowait().to_dict())
    return out


def run(style, scenario, **cfg):
    port = free_port()
    pipeline = Pipeline("t", 1000, [])
    settings = {"interval_s": 0.5, **cfg}
    tarpits = Tarpits({port: style}, TarpitConfig(**settings), pipeline, host="127.0.0.1")

    async def main():
        await tarpits.start()
        try:
            return await scenario(port)
        finally:
            await tarpits.stop()

    result = asyncio.run(main())
    return result, drain(pipeline), pipeline.counters


@pytest.mark.parametrize("style", list(TarpitStyle))
def test_chunks_look_right(style):
    for _ in range(50):
        piece = chunk(style)
        assert 0 < len(piece) <= 80
        if style is TarpitStyle.SSH:
            assert piece.endswith(b"\r\n") and not piece.startswith(b"SSH-")
        if style is TarpitStyle.SMTP:
            assert piece.startswith(b"220-")  # never "220 ": the greeting never ends
        if style is TarpitStyle.HTTP:
            assert piece.startswith(b"X-") and b": " in piece
    assert opening(TarpitStyle.HTTP).startswith(b"HTTP/1.1 200")


def test_ssh_tarpit_trickles_and_records():
    async def scenario(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"SSH-2.0-libssh\r\n")
        lines = []
        for _ in range(3):
            lines.append(await asyncio.wait_for(reader.readline(), 3))
        writer.close()
        await asyncio.sleep(0.8)
        return lines

    lines, records, counters = run(TarpitStyle.SSH, scenario)
    assert len(lines) == 3 and all(line.endswith(b"\r\n") for line in lines)
    kinds = [r["kind"] for r in records]
    assert kinds == ["tarpit_enter", "tarpit_exit"]
    exit_detail = records[1]["detail"]
    assert exit_detail["reason"] == "client_closed" and exit_detail["style"] == "ssh"
    assert exit_detail["bytes_received"] == len(b"SSH-2.0-libssh\r\n")
    assert exit_detail["duration_s"] >= 1.0 and exit_detail["bytes_sent"] > 0


def test_max_duration_ends_the_connection():
    async def scenario(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        data = await asyncio.wait_for(reader.read(), 15)  # until the tarpit closes
        writer.close()
        return data

    _, records, _ = run(TarpitStyle.SMTP, scenario, max_duration_s=10, interval_s=2)
    assert records[-1]["detail"]["reason"] == "max_duration"
    assert 9.5 <= records[-1]["detail"]["duration_s"] <= 11


def test_per_source_and_total_limits():
    async def scenario(port):
        conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(4)]
        await asyncio.sleep(0.3)
        for _, writer in conns:
            writer.close()
        await asyncio.sleep(0.8)

    _, records, counters = run(TarpitStyle.BANNER, scenario, max_per_source=2)
    assert counters["tarpit_refused_limit"] == 2
    assert sum(r["kind"] == "tarpit_enter" for r in records) == 2

    _, _, counters = run(TarpitStyle.BANNER, scenario, max_connections=1)
    assert counters["tarpit_refused_limit"] == 3


def test_shutdown_closes_held_connections():
    async def scenario(port):
        conn = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.3)
        return conn  # still open when the tarpits stop

    _, records, _ = run(TarpitStyle.HTTP, scenario)
    assert records[-1]["kind"] == "tarpit_exit"
    assert records[-1]["detail"]["reason"] == "shutdown"


def test_bandwidth_bucket():
    bucket = Bandwidth(100)
    assert bucket.take(80, now=bucket.last)
    assert not bucket.take(50, now=bucket.last)
    assert bucket.take(50, now=bucket.last + 1.0)  # refilled


def test_port_in_use():
    async def main():
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            tarpits = Tarpits({port: TarpitStyle.SSH}, TarpitConfig(), Pipeline("t", 10, []),
                              host="127.0.0.1")
            with pytest.raises(TarpitError, match=str(port)):
                await tarpits.start()

    asyncio.run(main())


def test_summary_adds_tarpit_time():
    pipeline = Pipeline("t", 100, [])
    summarizer = Summarizer(pipeline, 300, 100, 64)
    from flensburg.records import Record
    for duration in (12.5, 30.0):
        summarizer.observe(Record(kind="tarpit_exit", src_ip="198.51.100.7", proto="tcp",
                                  sensor="t", seq=1, dst_port=22,
                                  detail={"duration_s": duration}))
    summarizer.close_window()
    summary = pipeline.queue.get_nowait()
    assert summary.detail["tarpit_s"] == 42.5
