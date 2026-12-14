"""Reads the live stream of an antenna (``/v1/stream``) and hands every record to the hub."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
import time
from collections.abc import Callable
from typing import Any

import aiohttp

from .. import SCHEMA_VERSION
from .config import AntennaSource

log = logging.getLogger(__name__)

MAX_LINE = 256 * 1024
BACKOFF_MAX = 60.0


def client_ssl_context(src: AntennaSource) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(src.ca_file))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if src.client_cert is not None and src.client_key is not None:
        ctx.load_cert_chain(str(src.client_cert), str(src.client_key))
    return ctx


class SseParser:
    """Incremental Server-Sent Events parser (only the fields the antenna uses)."""

    def __init__(self) -> None:
        self.event = "message"
        self.data: list[str] = []
        self.last_id: str | None = None

    def feed_line(self, line: str) -> tuple[str, str, str | None] | None:
        if line == "":
            if not self.data:
                self.event = "message"
                return None
            out = (self.event, "\n".join(self.data), self.last_id)
            self.event, self.data = "message", []
            return out
        if line.startswith(":"):
            return None
        key, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if key == "event":
            self.event = value
        elif key == "data":
            self.data.append(value)
        elif key == "id":
            self.last_id = value
        return None


class AntennaClient:
    """Keeps one stream open, resumes from the last seen record after a disconnect."""

    def __init__(self, src: AntennaSource, on_record: Callable[[str, dict[str, Any]], None],
                 on_gap: Callable[[str, str], None] | None = None,
                 resume: int | None = None) -> None:
        self.src = src
        self.on_record = on_record
        self.on_gap = on_gap
        # Where the console stopped last time (from its store): resume exactly there.
        self.last_seq: int | None = resume
        self.connected = False
        self.records = 0
        self.errors = 0
        self.last_error: str | None = None
        self.last_record_at: float | None = None
        self.sensor_status: dict[str, Any] | None = None
        self.sensor_status_at: float | None = None
        self._ssl: ssl.SSLContext | None = None

    def status(self) -> dict[str, Any]:
        return {
            "name": self.src.name, "connected": self.connected, "records": self.records,
            "last_seq": self.last_seq, "errors": self.errors, "last_error": self.last_error,
            "last_record_at": self.last_record_at, "lat": self.src.lat, "lon": self.src.lon,
        }

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "text/event-stream", "User-Agent": "flensburg-console"}
        if self.src.token_file is not None:
            token = self.src.token_file.read_text(encoding="utf-8").strip()
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _start_cursor(self, session: aiohttp.ClientSession) -> int | None:
        """Ask the antenna where it is, to start ``backlog`` records back."""
        if self.last_seq is not None:
            return self.last_seq
        if self.src.backlog == 0:
            return None
        async with session.get(f"{self.src.url}/v1/status", ssl=self._ssl,
                               headers=self._headers(),
                               timeout=aiohttp.ClientTimeout(total=20)) as resp:
            resp.raise_for_status()
            status = await resp.json()
        self.sensor_status = status
        self.sensor_status_at = time.time()
        last = (status.get("archive") or {}).get("last_seq")
        if not isinstance(last, int):
            return None
        return max(0, last - self.src.backlog)

    async def run_once(self, session: aiohttp.ClientSession) -> None:
        if self._ssl is None:
            self._ssl = client_ssl_context(self.src)
        after = await self._start_cursor(session)
        params = {}
        if after is not None:
            params["after"] = str(after)
        if self.src.records == "summary":
            params["kinds"] = "summary"
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=20, sock_read=60)
        async with session.get(f"{self.src.url}/v1/stream", params=params, ssl=self._ssl,
                               headers=self._headers(), timeout=timeout,
                               read_bufsize=MAX_LINE) as resp:
            resp.raise_for_status()
            self.connected = True
            self.last_error = None
            parser = SseParser()
            async for raw in resp.content:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                event = parser.feed_line(line)
                if event is None:
                    continue
                kind, data, _ = event
                if kind == "record":
                    self._record(data)
                elif kind == "gap" and self.on_gap is not None:
                    self.on_gap(self.src.name, data)

    def _record(self, data: str) -> None:
        try:
            rec = json.loads(data)
        except ValueError:
            return
        if not isinstance(rec, dict) or rec.get("schema") != SCHEMA_VERSION:
            return
        seq = rec.get("seq")
        if isinstance(seq, int):
            if self.last_seq is not None and seq <= self.last_seq:
                return
            self.last_seq = seq
        self.records += 1
        self.last_record_at = time.time()
        self.on_record(self.src.name, rec)

    async def poll_status(self, session: aiohttp.ClientSession, every_s: float = 60) -> None:
        """Ask the antenna for its counters now and then (the tarpit view uses them)."""
        while True:
            if self._ssl is None:
                self._ssl = client_ssl_context(self.src)
            try:
                async with session.get(f"{self.src.url}/v1/status", ssl=self._ssl,
                                       headers=self._headers(),
                                       timeout=aiohttp.ClientTimeout(total=20)) as resp:
                    resp.raise_for_status()
                    status = await resp.json()
                if isinstance(status, dict):
                    self.sensor_status = status
                    self.sensor_status_at = time.time()
            except asyncio.CancelledError:
                raise
            except (aiohttp.ClientError, TimeoutError, OSError, ssl.SSLError, ValueError):
                pass  # the stream reports connection problems; this is best effort
            await asyncio.sleep(every_s)

    async def run(self, session: aiohttp.ClientSession) -> None:
        delay = 1.0
        while True:
            try:
                await self.run_once(session)
                delay = 1.0
                self.last_error = "stream ended"
            except asyncio.CancelledError:
                raise
            except (aiohttp.ClientError, TimeoutError, OSError, ssl.SSLError, ValueError) as exc:
                self.errors += 1
                self.last_error = str(exc) or exc.__class__.__name__
                log.warning("antenna %s: %s", self.src.name, self.last_error)
            finally:
                self.connected = False
            await asyncio.sleep(delay * (0.5 + random.random()))  # noqa: S311 - jitter only
            delay = min(BACKOFF_MAX, delay * 2)
