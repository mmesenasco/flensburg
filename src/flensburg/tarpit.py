"""Tarpits: keep automated scanners busy for as long as the limits allow.

Each style sends something believable, a little at a time, and never finishes:

- ``ssh``: endless pre-banner lines (RFC 4253 lets a server send lines before its version
  string), the technique of endlessh (Unlicense), reimplemented here;
- ``http``: a status line, then endless header lines;
- ``smtp``: an endless multi-line ``220-`` greeting;
- ``banner``: a few random bytes at a time.

What the client sends is read and thrown away (up to a small limit), only to notice when it
leaves. Limits: connections in total and per source, duration of each connection, and bytes per
second for all tarpits together. Each connection gives a ``tarpit_enter`` and a ``tarpit_exit``
record.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import secrets
import socket
import string
import time
from collections import Counter
from collections.abc import Iterable

from .config import TarpitConfig, TarpitStyle
from .pipeline import Pipeline
from .records import Record

#: Bytes of client data read (and discarded) per connection before reading stops.
DISCARD_LIMIT = 64 * 1024
WRITE_TIMEOUT_S = 30.0
#: What is kept of the client's opening: an SSH client's version line and key-exchange offer
#: (a fingerprint of the tool), or the first line of anything else (an SMTP greeting).
KEEP_SSH = 2048
KEEP_LINE = 200
_ALNUM = string.ascii_letters + string.digits


def client_opening(data: bytes) -> bytes:
    """What is worth keeping of what a client sent: an SSH version line with the key-exchange
    packet after it, a TLS hello, or only the first line of anything else (never what follows,
    which could be a login)."""
    if data.startswith((b"SSH-", b"\x16\x03")):  # SSH, or a TLS hello (its JA4)
        return data[:KEEP_SSH]
    return data.split(b"\n", 1)[0].rstrip(b"\r")[:KEEP_LINE]


class TarpitError(Exception):
    """A tarpit port could not be opened."""


def _word(low: int, high: int) -> str:
    length = low + secrets.randbelow(high - low + 1)
    return "".join(secrets.choice(_ALNUM) for _ in range(length))


def opening(style: TarpitStyle) -> bytes:
    """What is sent as soon as the client connects."""
    if style is TarpitStyle.HTTP:
        return b"HTTP/1.1 200 OK\r\n"
    return b""


def chunk(style: TarpitStyle) -> bytes:
    """One small piece of the never-ending answer."""
    if style is TarpitStyle.SSH:
        # Must not start with "SSH-", or the client would take it as the version string.
        return f"{_word(1, 2)}{_word(4, 30)}\r\n".encode()
    if style is TarpitStyle.HTTP:
        return f"X-{_word(4, 12)}: {_word(8, 40)}\r\n".encode()
    if style is TarpitStyle.SMTP:
        return f"220-{_word(8, 50)}\r\n".encode()
    return secrets.token_bytes(1 + secrets.randbelow(16))


class Bandwidth:
    """Shared token bucket: bytes per second for all tarpits together."""

    def __init__(self, per_second: int) -> None:
        self.rate = float(per_second)
        self.tokens = float(per_second)
        self.last = time.monotonic()

    def take(self, size: int, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self.tokens = min(self.rate, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= size:
            self.tokens -= size
            return True
        return False


def _peer(writer: asyncio.StreamWriter) -> tuple[str, int]:
    peer = writer.get_extra_info("peername") or ("?", 0)
    host = str(peer[0])
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, int(peer[1])


class Tarpits:
    def __init__(self, styles: dict[int, TarpitStyle], cfg: TarpitConfig, pipeline: Pipeline,
                 host: str | None = None) -> None:
        self.styles = dict(styles)
        self.cfg = cfg
        self.pipeline = pipeline
        self.host = host
        self.bandwidth = Bandwidth(cfg.max_bytes_per_s)
        self.active = 0
        self.per_source: Counter[str] = Counter()
        self.servers: list[asyncio.Server] = []
        self._tasks: set[asyncio.Task] = set()

    # -- records ------------------------------------------------------------------------------

    def _record(self, kind: str, src_ip: str, src_port: int, port: int, detail: dict) -> None:
        self.pipeline.offer(Record(
            kind=kind, src_ip=src_ip, src_port=src_port, dst_port=port, proto="tcp",
            sensor=self.pipeline.sensor, seq=self.pipeline.sequencer.next(), detail=detail,
        ))

    # -- connections --------------------------------------------------------------------------

    async def _discard(self, reader: asyncio.StreamReader, gone: asyncio.Event,
                       received: list[int], opening_data: bytearray) -> None:
        try:
            while received[0] < DISCARD_LIMIT:
                data = await reader.read(4096)
                if not data:
                    break
                received[0] += len(data)
                if len(opening_data) < KEEP_SSH:
                    opening_data += data[:KEEP_SSH - len(opening_data)]
            if received[0] >= DISCARD_LIMIT:
                await asyncio.Event().wait()  # stop reading, keep the connection
        except (ConnectionError, OSError):
            pass
        finally:
            gone.set()

    async def handle(self, port: int, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        counters = self.pipeline.counters
        src_ip, src_port = _peer(writer)
        if (self.active >= self.cfg.max_connections
                or self.per_source[src_ip] >= self.cfg.max_per_source):
            counters["tarpit_refused_limit"] += 1
            writer.transport.abort()
            return
        style = self.styles[port]
        self.active += 1
        self.per_source[src_ip] += 1
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        started = time.monotonic()
        sent = 0
        received = [0]
        opening_data = bytearray()
        reason = "client_closed"
        gone = asyncio.Event()
        discard = asyncio.create_task(self._discard(reader, gone, received, opening_data))
        self._record("tarpit_enter", src_ip, src_port, port,
                     {"handler": "tarpit", "style": style.value})
        try:
            first = opening(style)
            if first and self.bandwidth.take(len(first)):
                writer.write(first)
                sent += len(first)
            while True:
                elapsed = time.monotonic() - started
                if elapsed >= self.cfg.max_duration_s:
                    reason = "max_duration"
                    break
                wait = min(self.cfg.interval_s, self.cfg.max_duration_s - elapsed)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(gone.wait(), wait)
                if gone.is_set():
                    reason = "client_closed"
                    break
                piece = chunk(style)
                if not self.bandwidth.take(len(piece)):
                    counters["tarpit_throttled"] += 1
                    continue
                writer.write(piece)
                await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT_S)
                sent += len(piece)
        except (ConnectionError, OSError):
            reason = "client_closed"
        except TimeoutError:
            reason = "write_timeout"
        except asyncio.CancelledError:
            reason = "shutdown"
            raise
        finally:
            discard.cancel()
            writer.transport.abort()
            self.active -= 1
            self.per_source[src_ip] -= 1
            if self.per_source[src_ip] <= 0:
                del self.per_source[src_ip]
            if task is not None:
                self._tasks.discard(task)
            duration = time.monotonic() - started
            counters["tarpit_seconds"] += int(duration)
            detail = {
                "handler": "tarpit", "style": style.value, "reason": reason,
                "duration_s": round(duration, 1), "bytes_sent": sent,
                "bytes_received": received[0],
            }
            kept = client_opening(bytes(opening_data))
            if kept:
                detail["data_b64"] = base64.b64encode(kept).decode()
            self._record("tarpit_exit", src_ip, src_port, port, detail)

    # -- servers ------------------------------------------------------------------------------

    async def start(self) -> None:
        for port in sorted(self.styles):
            async def handler(reader, writer, port=port):
                await self.handle(port, reader, writer)
            try:
                server = await asyncio.start_server(
                    handler, host=self.host, port=port, backlog=256, reuse_address=True,
                    family=socket.AF_UNSPEC)
            except OSError as exc:
                await self.stop()
                raise TarpitError(f"cannot listen on port {port}: {exc.strerror or exc}") from exc
            self.servers.append(server)

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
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


def styles_from_rules(rules: Iterable) -> dict[int, TarpitStyle]:
    from .config import HandlerKind
    styles: dict[int, TarpitStyle] = {}
    for rule in rules:
        if rule.handler is HandlerKind.TARPIT and rule.style is not None:
            for port in rule.ports:
                styles[port] = rule.style
    return styles
