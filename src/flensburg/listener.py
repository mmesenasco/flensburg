"""Low-interaction listeners.

On each listener port flensburg accepts the connection, reads at most ``read_limit_bytes`` for at
most ``read_timeout_s``, never answers, and closes. One record per connection: ``payload`` when
the client sent something, ``connect`` when it did not. Connection counts are limited in total
and per source; past a limit the connection is closed at once and counted.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import socket
import time
from collections import Counter
from collections.abc import Iterable

from .config import ListenerConfig
from .pipeline import Pipeline
from .protocols import classify, printable, redact
from .records import Record


class ListenerError(Exception):
    """A listener port could not be opened."""


def _peer(writer: asyncio.StreamWriter) -> tuple[str, int]:
    peer = writer.get_extra_info("peername") or ("?", 0)
    host = str(peer[0])
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, int(peer[1])


def _local_port(writer: asyncio.StreamWriter) -> int:
    sock = writer.get_extra_info("sockname") or ("?", 0)
    return int(sock[1])


class Listeners:
    def __init__(self, ports: Iterable[int], cfg: ListenerConfig, pipeline: Pipeline,
                 host: str | None = None) -> None:
        self.ports = sorted(set(ports))
        self.cfg = cfg
        self.pipeline = pipeline
        self.host = host
        self.active = 0
        self.per_source: Counter[str] = Counter()
        self.servers: list[asyncio.Server] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        counters = self.pipeline.counters
        src_ip, src_port = _peer(writer)
        dst_port = _local_port(writer)
        if (self.active >= self.cfg.max_connections
                or self.per_source[src_ip] >= self.cfg.max_per_source):
            counters["listener_refused_limit"] += 1
            writer.transport.abort()
            return
        self.active += 1
        self.per_source[src_ip] += 1
        started = time.monotonic()
        data = b""
        timed_out = False
        first_byte: float | None = None
        try:
            deadline = started + self.cfg.read_timeout_s
            # One byte past the limit, never kept, tells a cut payload from one that just fits.
            while len(data) <= self.cfg.read_limit_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    chunk = await asyncio.wait_for(
                        reader.read(self.cfg.read_limit_bytes + 1 - len(data)), remaining)
                except TimeoutError:
                    timed_out = True
                    break
                if not chunk:
                    break
                if first_byte is None:
                    first_byte = time.monotonic() - started
                data += chunk
        except (ConnectionError, OSError):
            counters["listener_connection_errors"] += 1
        finally:
            self.active -= 1
            self.per_source[src_ip] -= 1
            if self.per_source[src_ip] <= 0:
                del self.per_source[src_ip]
            writer.transport.abort()  # no goodbye: a reset ends the conversation
        self._record(src_ip, src_port, dst_port, data, timed_out,
                     time.monotonic() - started, first_byte)

    def _record(self, src_ip: str, src_port: int, dst_port: int, data: bytes, timed_out: bool,
                duration: float, first_byte: float | None = None) -> None:
        truncated = len(data) > self.cfg.read_limit_bytes
        data = data[:self.cfg.read_limit_bytes]
        protocol, fields = classify(data, dst_port)
        redacted = False
        if not self.cfg.capture_credentials:
            data, redacted = redact(protocol, data)
        detail: dict = {
            "handler": "listener",
            "protocol": protocol,
            "bytes": len(data),
            "truncated": truncated,
            "timed_out": timed_out,
            "duration_ms": int(duration * 1000),
        }
        if first_byte is not None:
            detail["first_byte_ms"] = int(first_byte * 1000)
        if data:
            detail["text"] = printable(data)
            detail["data_b64"] = base64.b64encode(data).decode("ascii")
        if redacted:
            detail["redacted"] = True
        detail.update(fields)
        self.pipeline.offer(Record(
            kind="payload" if data else "connect",
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto="tcp",
            sensor=self.pipeline.sensor,
            seq=self.pipeline.sequencer.next(),
            detail=detail,
        ))

    async def start(self) -> None:
        for port in self.ports:
            try:
                server = await asyncio.start_server(
                    self.handle, host=self.host, port=port, backlog=128,
                    reuse_address=True, limit=self.cfg.read_limit_bytes,
                    family=socket.AF_UNSPEC)
            except OSError as exc:
                await self.stop()
                raise ListenerError(f"cannot listen on port {port}: "
                                    f"{exc.strerror or exc}") from exc
            self.servers.append(server)

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
        for server in self.servers:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), 2)
        self.servers.clear()

    async def run(self) -> None:
        await self.start()
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()
