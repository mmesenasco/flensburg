import asyncio
import base64
import socket

import pytest

from flensburg.config import ListenerConfig
from flensburg.listener import ListenerError, Listeners
from flensburg.pipeline import Pipeline


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def drain(pipeline):
    out = []
    while not pipeline.queue.empty():
        out.append(pipeline.queue.get_nowait().to_dict())
    return out


async def send(port, data=b"", wait=0.2, close=True):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    if data:
        writer.write(data)
        await writer.drain()
    if close:
        writer.write_eof()
    await asyncio.sleep(wait)
    got = await reader.read(100)
    writer.close()
    return got


def run_with(cfg_kwargs, scenario):
    port = free_port()
    pipeline = Pipeline("t", 1000, [])
    cfg = ListenerConfig(**cfg_kwargs)

    async def main():
        listeners = Listeners([port], cfg, pipeline, host="127.0.0.1")
        await listeners.start()
        try:
            await scenario(port)
            await asyncio.sleep(0.2)
        finally:
            await listeners.stop()

    asyncio.run(main())
    return drain(pipeline), pipeline.counters


def test_payload_record_and_no_answer():
    answers = []

    async def scenario(port):
        answers.append(await send(port, b"GET /HNAP1/ HTTP/1.1\r\nHost: a\r\n\r\n"))

    records, _ = run_with({}, scenario)
    assert answers == [b""]  # the listener never answers
    assert len(records) == 1
    rec = records[0]
    assert rec["kind"] == "payload" and rec["proto"] == "tcp"
    assert rec["detail"]["protocol"] == "http" and rec["detail"]["path"] == "/HNAP1/"
    assert base64.b64decode(rec["detail"]["data_b64"]).startswith(b"GET /HNAP1/")


def test_silent_client_times_out_as_connect():
    async def scenario(port):
        await send(port, close=False, wait=1.5)

    records, _ = run_with({"read_timeout_s": 1}, scenario)
    assert records[0]["kind"] == "connect"
    assert records[0]["detail"]["timed_out"] is True


def test_read_limit():
    async def scenario(port):
        await send(port, b"A" * 5000)

    records, _ = run_with({"read_limit_bytes": 100}, scenario)
    assert records[0]["detail"]["bytes"] == 100
    assert records[0]["detail"]["truncated"] is True


def test_credentials_redacted_by_default_and_kept_when_asked():
    data = b"GET / HTTP/1.1\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"

    async def scenario(port):
        await send(port, data)

    records, _ = run_with({}, scenario)
    assert "c2VjcmV0" not in records[0]["detail"]["text"]
    assert records[0]["detail"]["redacted"] is True
    records, _ = run_with({"capture_credentials": True}, scenario)
    assert "c2VjcmV0" in records[0]["detail"]["text"]


def test_per_source_limit():
    async def scenario(port):
        conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        await asyncio.sleep(0.3)
        for _, writer in conns:
            writer.close()

    records, counters = run_with({"max_per_source": 1, "read_timeout_s": 1}, scenario)
    assert counters["listener_refused_limit"] == 2
    assert len(records) == 1


def test_port_in_use_is_reported():
    async def main():
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            listeners = Listeners([port], ListenerConfig(), Pipeline("t", 10, []),
                                  host="127.0.0.1")
            with pytest.raises(ListenerError, match=str(port)):
                await listeners.start()

    asyncio.run(main())


def test_wait_before_the_first_byte():
    async def scenario(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.3)
        writer.write(b"hello")
        writer.write_eof()
        await reader.read(10)
        writer.close()

    out = run_with({}, scenario)
    assert 250 <= out[0][-1]["detail"]["first_byte_ms"] <= 2000


def test_truncated_only_when_something_was_cut():
    for size, cut in ((99, False), (100, False), (101, True)):
        async def scenario(port, size=size):
            await send(port, b"x" * size)

        records, _ = run_with({"read_limit_bytes": 100}, scenario)
        d = records[0]["detail"]
        assert (d["truncated"], d["bytes"]) == (cut, min(size, 100))
