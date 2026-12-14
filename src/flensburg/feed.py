"""Read-only HTTPS feed.

Consumers pull records with a cursor; the sensor never connects to them. Every request goes
through, in order: TLS (optionally with client certificates), the address allow-list, a per-client
rate limit and, when configured, a bearer token. Only ``GET`` on a fixed set of paths with known
query parameters is accepted.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import ssl
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from aiohttp import web

from . import SCHEMA_VERSION, __version__
from .archive import Archive, seq_of
from .config import FeedConfig
from .pipeline import Pipeline

DEFAULT_LIMIT = 1000
STREAM_BATCH = 500
STREAM_KEEPALIVE_S = 15.0
MIN_TOKEN_LENGTH = 32
#: Clients remembered by the rate limiter; the least recently seen are forgotten first.
RATE_TABLE_SIZE = 1024


def parse_window(text: str) -> int | None:
    """``30m``, ``24h`` or ``7d`` in seconds; ``None`` if invalid or longer than 7 days."""
    if len(text) < 2 or len(text) > 6 or not text[:-1].isdigit():
        return None
    unit = {"m": 60, "h": 3600, "d": 86400}.get(text[-1])
    if unit is None:
        return None
    seconds = int(text[:-1]) * unit
    return seconds if 0 < seconds <= 7 * 86400 else None


class FeedError(Exception):
    """The feed cannot start with this configuration."""


def load_tokens(path: Path) -> list[bytes]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FeedError(f"cannot read tokens_file {path}: {exc.strerror or exc}") from exc
    tokens = [line.strip() for line in text.splitlines()]
    tokens = [t for t in tokens if t and not t.startswith("#")]
    if not tokens:
        raise FeedError(f"tokens_file {path} holds no token")
    short = [t for t in tokens if len(t) < MIN_TOKEN_LENGTH]
    if short:
        raise FeedError(f"tokens in {path} must be at least {MIN_TOKEN_LENGTH} characters")
    return [t.encode() for t in tokens]


def build_ssl_context(cfg: FeedConfig) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(str(cfg.tls_cert), str(cfg.tls_key))
        if cfg.client_ca is not None:
            ctx.load_verify_locations(cafile=str(cfg.client_ca))
            ctx.verify_mode = ssl.CERT_REQUIRED
    except (OSError, ssl.SSLError) as exc:
        raise FeedError(f"cannot load the feed certificates: {exc}") from exc
    return ctx


class RateLimiter:
    """Token bucket per client address, with a bounded table."""

    def __init__(self, per_minute: int) -> None:
        self.rate = per_minute / 60.0
        self.burst = float(max(1, per_minute // 6))
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def allow(self, client: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        tokens, last = self._buckets.pop(client, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        allowed = tokens >= 1.0
        if allowed:
            tokens -= 1.0
        self._buckets[client] = (tokens, now)
        while len(self._buckets) > RATE_TABLE_SIZE:
            self._buckets.popitem(last=False)
        return allowed


def _error(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


class Feed:
    def __init__(self, cfg: FeedConfig, archive: Archive, pipeline: Pipeline,
                 tokens: list[bytes] | None = None, opencanary: Any = None,
                 scanners: Any = None, push: Any = None, recent: Any = None,
                 services: dict[str, list[int]] | None = None) -> None:
        self.cfg = cfg
        self.archive = archive
        self.pipeline = pipeline
        self.tokens = tokens or []
        self.networks = [ipaddress.ip_network(n, strict=False) for n in cfg.allow_from]
        self.limiter = RateLimiter(cfg.requests_per_minute)
        self.started = time.monotonic()
        self.opencanary = opencanary
        self.services = services or {}
        self.scanners = scanners
        self.push = push
        self.recent = recent
        self.streams = 0

    # -- application ------------------------------------------------------------------------

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._guard], client_max_size=1024)
        app.router.add_get("/v1/records", self.records, allow_head=False)
        app.router.add_get("/v1/summaries", self.summaries, allow_head=False)
        app.router.add_get("/v1/stream", self.stream, allow_head=False)
        app.router.add_get("/v1/scanners.txt", self.scanners_txt, allow_head=False)
        app.router.add_get("/v1/status", self.status, allow_head=False)
        app.on_response_prepare.append(self._headers)
        return app

    @staticmethod
    async def _headers(_request: web.Request, response: web.StreamResponse) -> None:
        response.headers["Server"] = "flensburg"
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"

    def _client_allowed(self, remote: str | None) -> bool:
        if not self.networks:
            return True
        try:
            address = ipaddress.ip_address(remote or "")
        except ValueError:
            return False
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return any(address in network for network in self.networks)

    def _token_ok(self, header: str | None) -> bool:
        if not self.tokens:
            return True
        if not header or not header.startswith("Bearer "):
            return False
        offered = header[7:].strip().encode()
        # Compare with every token so the time taken does not tell which one is close.
        result = False
        for token in self.tokens:
            result |= hmac.compare_digest(offered, token)
        return result

    @web.middleware
    async def _guard(self, request: web.Request, handler):
        counters = self.pipeline.counters
        if not self._client_allowed(request.remote):
            counters["feed_denied_address"] += 1
            return _error(403, "forbidden")
        if not self.limiter.allow(request.remote or "?"):
            counters["feed_rate_limited"] += 1
            return _error(429, "too many requests")
        if not self._token_ok(request.headers.get("Authorization")):
            counters["feed_denied_token"] += 1
            return _error(401, "unauthorized")
        counters["feed_requests"] += 1
        try:
            return await handler(request)
        except web.HTTPException as exc:
            return _error(exc.status, exc.reason)

    # -- handlers ---------------------------------------------------------------------------

    def _query(self, request: web.Request, allowed: set[str]) -> dict[str, int]:
        unknown = set(request.query) - allowed
        if unknown:
            raise web.HTTPBadRequest(reason=f"unknown parameter: {sorted(unknown)[0][:32]}")
        values: dict[str, int] = {}
        for key in allowed & set(request.query):
            raw = request.query.getall(key)
            if len(raw) != 1 or not raw[0].isdigit() or len(raw[0]) > 20:
                raise web.HTTPBadRequest(reason=f"{key} must be a non-negative integer")
            values[key] = int(raw[0])
        return values

    async def records(self, request: web.Request) -> web.StreamResponse:
        return await self._serve_records(request, None)

    async def summaries(self, request: web.Request) -> web.StreamResponse:
        return await self._serve_records(request, (b"summary",))

    async def stream(self, request: web.Request) -> web.StreamResponse:
        """Server-Sent Events: backlog from the cursor, then every new record as it is stored.

        ``after`` (or the ``Last-Event-ID`` header) sets the cursor; without it the stream starts
        with new records only. ``kinds=summary`` restricts it to summaries. Each event has the
        record's ``seq`` as id; ``event: gap`` says records were already gone; a comment line
        every ``STREAM_KEEPALIVE_S`` keeps idle connections open.
        """
        unknown = set(request.query) - {"after", "kinds"}
        if unknown:
            raise web.HTTPBadRequest(reason=f"unknown parameter: {sorted(unknown)[0][:32]}")
        kinds_raw = request.query.getall("kinds", [])
        if kinds_raw not in ([], ["summary"]):
            raise web.HTTPBadRequest(reason="kinds can only be 'summary'")
        kinds = ("summary",) if kinds_raw else None
        cursor_raw = request.query.getall("after", []) or (
            [request.headers["Last-Event-ID"]] if "Last-Event-ID" in request.headers else [])
        if len(cursor_raw) > 1 or (cursor_raw and (not cursor_raw[0].isdigit()
                                                   or len(cursor_raw[0]) > 20)):
            raise web.HTTPBadRequest(reason="after must be a non-negative integer")
        if self.recent is None:
            raise web.HTTPNotFound(reason="stream not available")
        if self.streams >= self.cfg.max_streams:
            self.pipeline.counters["feed_streams_refused"] += 1
            raise web.HTTPServiceUnavailable(reason="too many streams")
        after = int(cursor_raw[0]) if cursor_raw else (self.archive.last_seq or 0)

        response = web.StreamResponse(headers={
            "Content-Type": "text/event-stream",
            "X-Accel-Buffering": "no",
            "X-Flensburg-Schema": SCHEMA_VERSION,
        })
        self.streams += 1
        counters = self.pipeline.counters
        counters["feed_streams_opened"] += 1
        try:
            await response.prepare(request)
            await response.write(b"retry: 5000\n\n")
            byte_kinds = tuple(k.encode() for k in kinds) if kinds else None
            while True:
                if self.recent.covers(after):
                    lines = self.recent.since(after, STREAM_BATCH, kinds)
                else:
                    result = await asyncio.to_thread(self.archive.read, after, STREAM_BATCH,
                                                     byte_kinds)
                    lines = result.lines
                    if result.gap:
                        await response.write(b"event: gap\ndata: {}\n\n")
                    if not lines and result.last_seq is not None:
                        # Nothing of the requested kind up to here: jump to the buffer.
                        after = max(after, result.last_seq if kinds else after)
                if lines:
                    chunks = []
                    for line in lines:
                        seq = seq_of(line) or after
                        chunks.append(b"id: %d\nevent: record\ndata: " % seq
                                      + line.rstrip(b"\n") + b"\n\n")
                        after = seq
                    await response.write(b"".join(chunks))
                    counters["feed_stream_records"] += len(lines)
                    if len(lines) >= STREAM_BATCH:
                        continue
                if kinds and not lines and self.recent.last_seq is not None:
                    after = max(after, self.recent.last_seq)  # nothing of that kind yet
                if self.recent.last_seq is not None and self.recent.last_seq > after:
                    continue  # something arrived while we were sending
                if not await self.recent.wait(STREAM_KEEPALIVE_S):
                    await response.write(b": keepalive\n\n")
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            self.streams -= 1
        return response

    async def scanners_txt(self, request: web.Request) -> web.Response:
        unknown = set(request.query) - {"window"}
        if unknown:
            raise web.HTTPBadRequest(reason=f"unknown parameter: {sorted(unknown)[0][:32]}")
        raw = request.query.getall("window", ["24h"])
        seconds = parse_window(raw[0]) if len(raw) == 1 else None
        if seconds is None:
            raise web.HTTPBadRequest(reason="window must be like 30m, 24h or 7d (at most 7d)")
        if self.scanners is None:
            raise web.HTTPNotFound(reason="scanner list not available")
        addresses = self.scanners.since(time.time() - seconds)
        self.pipeline.counters["feed_scanners_served"] += len(addresses)
        body = "".join(a + "\n" for a in addresses)
        return web.Response(text=body, content_type="text/plain",
                            headers={"X-Flensburg-Count": str(len(addresses))})

    async def _serve_records(self, request: web.Request,
                             kinds: tuple[bytes, ...] | None) -> web.StreamResponse:
        query = self._query(request, {"after", "limit"})
        after = query.get("after", 0)
        limit = query.get("limit", DEFAULT_LIMIT)
        if not 1 <= limit <= self.cfg.max_limit:
            raise web.HTTPBadRequest(reason=f"limit must be between 1 and {self.cfg.max_limit}")
        result = await asyncio.to_thread(self.archive.read, after, limit, kinds)
        last_returned = after
        if result.lines:
            last_returned = seq_of(result.lines[-1]) or after
        self.pipeline.counters["feed_records_served"] += len(result.lines)
        headers = {
            "X-Flensburg-Schema": SCHEMA_VERSION,
            "X-Flensburg-Next-After": str(last_returned),
            "X-Flensburg-Gap": "true" if result.gap else "false",
        }
        if result.first_seq is not None:
            headers["X-Flensburg-First-Seq"] = str(result.first_seq)
        if result.last_seq is not None:
            headers["X-Flensburg-Last-Seq"] = str(result.last_seq)
        return web.Response(body=b"".join(result.lines), headers=headers,
                            content_type="application/x-ndjson")

    async def status(self, request: web.Request) -> web.Response:
        self._query(request, set())
        data: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "version": __version__,
            "sensor": self.pipeline.sensor,
            "uptime_s": int(time.monotonic() - self.started),
            "archive": {
                "first_seq": self.archive.first_seq,
                "last_seq": self.archive.last_seq,
                "segments": len(self.archive.segments),
                "bytes": self.archive.total_bytes,
                "max_bytes": self.archive.max_bytes,
                "retention_days": self.archive.retention_s // 86400,
                "dropped_records": self.archive.dropped_records,
            },
            "opencanary": self._opencanary_status(),
            "push": self.push.status() if self.push is not None else None,
            "queue": self.pipeline.queue.qsize(),
            "counters": dict(sorted(self.pipeline.counters.items())),
            # What answers on which port, so a reader can compare it with what the
            # Internet's search engines say about this address.
            "services": self.services,
            "feed_port": self.cfg.port,
        }
        return web.Response(text=json.dumps(data, separators=(",", ":")),
                            content_type="application/json")

    def _opencanary_status(self) -> dict[str, Any] | None:
        if self.opencanary is None:
            return None
        last = self.opencanary.last_line_at
        return {
            "stale": self.opencanary.stale,
            "last_line_age_s": None if last is None else int(time.time() - last),
        }

    # -- server -----------------------------------------------------------------------------

    async def serve(self, ssl_context: ssl.SSLContext | None) -> None:
        runner = web.AppRunner(self.app(), access_log=None, handle_signals=False)
        await runner.setup()
        site = web.TCPSite(runner, self.cfg.host, self.cfg.port, ssl_context=ssl_context,
                           backlog=64)
        try:
            await site.start()
        except OSError as exc:
            await runner.cleanup()
            raise FeedError(f"cannot listen on {self.cfg.host}:{self.cfg.port}: "
                            f"{exc.strerror or exc}") from exc
        try:
            await asyncio.Event().wait()
        finally:
            await runner.cleanup()
