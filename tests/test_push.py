import asyncio
import json
import ssl
from datetime import UTC, datetime, timedelta

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from flensburg.archive import Archive
from flensburg.cli import main
from flensburg.config import PushConfig
from flensburg.pipeline import Pipeline
from flensburg.push import Pusher, PushRejected, client_ssl_context, replay
from flensburg.records import Record

TOKEN = "p" * 40


class Receiver:
    """HTTPS endpoint that stores what it receives and can fail on demand."""

    def __init__(self, fail_first: int = 0) -> None:
        self.bodies: list[bytes] = []
        self.headers: list[dict] = []
        self.fail_first = fail_first

    async def handle(self, request: web.Request) -> web.Response:
        if self.fail_first > 0:
            self.fail_first -= 1
            return web.Response(status=503)
        self.bodies.append(await request.read())
        self.headers.append(dict(request.headers))
        return web.Response(status=204)

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/ingest", self.handle)
        return app

    def seqs(self) -> list[int]:
        return [json.loads(line)["seq"] for body in self.bodies for line in body.splitlines()]


def server_ctx(pki):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(str(pki / "server.crt"), str(pki / "server.key"))
    return ctx


def fill(archive, first, last, kind="syn"):
    for seq in range(first, last + 1):
        archive.write(Record(kind=kind, src_ip="198.51.100.7", proto="tcp", sensor="t",
                             seq=seq, dst_port=22).to_json())
    archive.flush()


def test_push_sends_batches_and_survives_failures(tmp_path, pki):
    archive = Archive(tmp_path / "a", 7, 2**30)
    fill(archive, 1, 5)
    (tmp_path / "token").write_text(TOKEN + "\n")
    receiver = Receiver(fail_first=1)

    async def scenario():
        server = TestServer(receiver.app(), host="127.0.0.1")
        await server.start_server(ssl=server_ctx(pki))
        cfg = PushConfig(enabled=True, url=f"https://127.0.0.1:{server.port}/ingest",
                         token_file=tmp_path / "token", ca_file=pki / "ca.crt", batch_size=4)
        pipeline = Pipeline("t", 100, [archive])
        state = tmp_path / "push.state"
        state.write_text('{"after": 0}')
        pusher = Pusher(cfg, archive, pipeline, state)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(PushRejected):
                await pusher.push_once(session)       # 503: nothing is lost
            assert pusher.after == 0
            assert await pusher.push_once(session) == 4
            fill(archive, 6, 7)
            assert await pusher.push_once(session) == 3
            assert await pusher.push_once(session) == 0
        await server.close()
        restarted = Pusher(cfg, archive, pipeline, state)
        return pusher, restarted, pipeline.counters

    pusher, restarted, counters = asyncio.run(scenario())
    assert receiver.seqs() == [1, 2, 3, 4, 5, 6, 7]
    assert receiver.headers[0]["Authorization"] == f"Bearer {TOKEN}"
    assert receiver.headers[0]["X-Flensburg-First-Seq"] == "1"
    assert receiver.headers[0]["Content-Type"] == "application/x-ndjson"
    assert restarted.after == 7  # the cursor survives a restart
    assert counters["push_records"] == 7 and counters["push_http_5xx"] == 1
    assert pusher.status()["lag"] == 0


def test_push_summaries_only(tmp_path, pki):
    archive = Archive(tmp_path / "a", 7, 2**30)
    fill(archive, 1, 3)
    fill(archive, 4, 4, kind="summary")
    receiver = Receiver()

    async def scenario():
        server = TestServer(receiver.app(), host="127.0.0.1")
        await server.start_server(ssl=server_ctx(pki))
        cfg = PushConfig(enabled=True, url=f"https://127.0.0.1:{server.port}/ingest",
                         ca_file=pki / "ca.crt", records="summary")
        state = tmp_path / "push.state"
        state.write_text('{"after": 0}')
        pusher = Pusher(cfg, archive, Pipeline("t", 10, []), state)
        async with aiohttp.ClientSession() as session:
            await pusher.push_once(session)
        await server.close()

    asyncio.run(scenario())
    assert receiver.seqs() == [4]


def test_first_start_begins_at_the_end(tmp_path, pki):
    archive = Archive(tmp_path / "a", 7, 2**30)
    fill(archive, 1, 10)
    cfg = PushConfig(enabled=True, url="https://127.0.0.1:1/x", ca_file=pki / "ca.crt")
    pusher = Pusher(cfg, archive, Pipeline("t", 10, []), tmp_path / "push.state")
    assert pusher.after == 10  # history is not flooded onto the receiver


def test_push_config_rules():
    with pytest.raises(ValueError, match="https"):
        PushConfig(enabled=True, url="http://x/in")
    with pytest.raises(ValueError, match="together"):
        PushConfig(enabled=True, url="https://x/in", client_cert="/c")


def write_recording(path, count, step_s):
    start = datetime(2026, 12, 13, 18, 0, tzinfo=UTC)
    with path.open("w") as fh:
        for i in range(count):
            ts = (start + timedelta(seconds=i * step_s)).isoformat().replace("+00:00", "Z")
            fh.write(json.dumps({"schema": "flensburg/1", "seq": i + 1, "ts": ts,
                                 "kind": "syn", "src_ip": "198.51.100.7"}) + "\n")


@pytest.mark.parametrize(("speed", "minimum", "maximum"), [(None, 0.0, 1.0), (4.0, 0.9, 3.0)])
def test_replay_pace(tmp_path, pki, speed, minimum, maximum):
    recording = tmp_path / "rec.jsonl"
    write_recording(recording, 50, 0.1)  # 4.9 s of original time
    receiver = Receiver()

    async def scenario():
        server = TestServer(receiver.app(), host="127.0.0.1")
        await server.start_server(ssl=server_ctx(pki))
        ctx = client_ssl_context(pki / "ca.crt", None, None)
        report = await replay(recording, f"https://127.0.0.1:{server.port}/ingest", speed,
                              10, 1, None, ctx)
        await server.close()
        return report

    report = asyncio.run(scenario())
    data = report.as_dict()
    assert data["records"] == 50 and data["batches"] == 5 and data["failed_batches"] == 0
    assert minimum <= data["elapsed_s"] <= maximum
    assert data["statuses"] == {"204": 5}
    assert data["latency_ms"]["p50"] is not None
    assert receiver.seqs() == list(range(1, 51))


def test_replay_cli_validation(tmp_path, capsys):
    rec = tmp_path / "r.jsonl"
    rec.write_text("")
    assert main(["replay", str(rec), "http://x/in"]) == 2
    assert main(["replay", str(rec), "https://x/in", "--speed", "fast"]) == 2
    assert main(["replay", str(rec), "https://x/in", "--cert", "c"]) == 2
    assert main(["replay", str(tmp_path / "missing"), "https://x/in"]) == 2
