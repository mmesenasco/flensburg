"""Optional push of records to an HTTPS endpoint, and the ``replay`` load-test tool.

Push reads from the local archive with its own cursor, exactly like a feed consumer, and POSTs
batches of JSON Lines. The cursor is saved after every accepted batch, so a restart neither
repeats nor skips records; failures are retried with exponential backoff and never drop data
that is still in the archive. Push is meant for labs and load tests: from a DMZ, prefer the
pull feed, so that the sensor never opens connections towards the internal network.

``flensburg replay`` sends a recorded JSON Lines file to an endpoint at the original pace, a
multiple of it, or as fast as possible, and reports throughput and latency.
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import statistics
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import aiohttp

from . import SCHEMA_VERSION, __version__
from .archive import Archive, seq_of
from .config import PushConfig
from .pipeline import Pipeline

BACKOFF_MIN_S = 1.0
BACKOFF_MAX_S = 300.0
IDLE_S = 2.0


class PushError(Exception):
    """Push cannot start with this configuration."""


def read_token(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise PushError(f"cannot read token_file {path}: {exc.strerror or exc}") from exc
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    raise PushError(f"token_file {path} holds no token")


def client_ssl_context(ca_file: Path | None, cert: Path | None,
                       key: Path | None) -> ssl.SSLContext:
    try:
        ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if cert is not None and key is not None:
            ctx.load_cert_chain(str(cert), str(key))
    except (OSError, ssl.SSLError) as exc:
        raise PushError(f"cannot load the push certificates: {exc}") from exc
    return ctx


def _headers(token: str | None, first: int | None, last: int | None) -> dict[str, str]:
    headers = {
        "Content-Type": "application/x-ndjson",
        "User-Agent": f"flensburg/{__version__}",
        "X-Flensburg-Schema": SCHEMA_VERSION,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if first is not None:
        headers["X-Flensburg-First-Seq"] = str(first)
    if last is not None:
        headers["X-Flensburg-Last-Seq"] = str(last)
    return headers


class Pusher:
    def __init__(self, cfg: PushConfig, archive: Archive, pipeline: Pipeline,
                 state_path: Path) -> None:
        self.cfg = cfg
        self.archive = archive
        self.pipeline = pipeline
        self.state_path = state_path
        self.token = read_token(cfg.token_file) if cfg.token_file else None
        self.ssl = client_ssl_context(cfg.ca_file, cfg.client_cert, cfg.client_key)
        self.after = self._load_cursor()
        self.backoff = 0.0
        self.last_error: str | None = None

    def _load_cursor(self) -> int:
        try:
            return int(json.loads(self.state_path.read_text())["after"])
        except (OSError, ValueError, KeyError, TypeError):
            # First start: begin with what is archived from now on, not the whole history.
            return self.archive.last_seq or 0

    def _save_cursor(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"after": self.after}))
        os.replace(tmp, self.state_path)

    def status(self) -> dict:
        last = self.archive.last_seq or 0
        return {"after": self.after, "lag": max(0, last - self.after),
                "backoff_s": round(self.backoff, 1), "last_error": self.last_error}

    async def push_once(self, session: aiohttp.ClientSession) -> int:
        """Send one batch. Returns the number of records accepted (0 when idle)."""
        kinds = (b"summary",) if self.cfg.records == "summary" else None
        result = await asyncio.to_thread(self.archive.read, self.after, self.cfg.batch_size,
                                         kinds)
        counters = self.pipeline.counters
        if result.gap:
            counters["push_gap"] += 1
        if not result.lines:
            if result.last_seq is not None and kinds is not None:
                self.after = max(self.after, result.last_seq)  # nothing of that kind
            return 0
        first, last = seq_of(result.lines[0]), seq_of(result.lines[-1])
        body = b"".join(result.lines)
        async with session.post(self.cfg.url, data=body, ssl=self.ssl,
                                headers=_headers(self.token, first, last)) as resp:
            await resp.read()
            counters[f"push_http_{resp.status // 100}xx"] += 1
            if not 200 <= resp.status < 300:
                raise PushRejected(resp.status)
        self.after = last or self.after
        self._save_cursor()
        counters["push_records"] += len(result.lines)
        return len(result.lines)

    async def run(self) -> None:
        timeout = aiohttp.ClientTimeout(total=self.cfg.timeout_s)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            while True:
                try:
                    sent = await self.push_once(session)
                    self.backoff = 0.0
                    self.last_error = None
                except (aiohttp.ClientError, TimeoutError, OSError, PushRejected) as exc:
                    self.pipeline.counters["push_failures"] += 1
                    self.last_error = str(exc)[:200] or type(exc).__name__
                    self.backoff = min(BACKOFF_MAX_S, max(BACKOFF_MIN_S, self.backoff * 2))
                    await asyncio.sleep(self.backoff)
                    continue
                if sent == 0:
                    await asyncio.sleep(IDLE_S)
                elif self.cfg.max_rate:
                    await asyncio.sleep(sent / self.cfg.max_rate)


class PushRejected(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"receiver answered HTTP {status}")
        self.status = status


# -- replay -----------------------------------------------------------------------------------

@dataclass
class ReplayReport:
    records: int = 0
    batches: int = 0
    failed_batches: int = 0
    statuses: Counter = field(default_factory=Counter)
    latencies: list[float] = field(default_factory=list)
    elapsed: float = 0.0

    def as_dict(self) -> dict:
        lat = sorted(self.latencies)

        def pct(p: float) -> float | None:
            if not lat:
                return None
            return round(lat[min(len(lat) - 1, int(p * len(lat)))] * 1000, 1)

        return {
            "records": self.records,
            "batches": self.batches,
            "failed_batches": self.failed_batches,
            "elapsed_s": round(self.elapsed, 2),
            "records_per_s": round(self.records / self.elapsed, 1) if self.elapsed else None,
            "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99),
                           "mean": round(statistics.fmean(lat) * 1000, 1) if lat else None},
            "statuses": dict(sorted(self.statuses.items())),
        }


def _ts(line: bytes) -> float | None:
    try:
        return datetime.fromisoformat(json.loads(line)["ts"]).timestamp()
    except (ValueError, KeyError, TypeError):
        return None


def iter_batches(path: Path, batch_size: int) -> Iterator[list[bytes]]:
    batch: list[bytes] = []
    with path.open("rb") as fh:
        for line in fh:
            if not line.strip():
                continue
            if not line.endswith(b"\n"):
                line += b"\n"
            batch.append(line)
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch


async def replay(path: Path, url: str, speed: float | None, batch_size: int, loops: int,
                 token: str | None, ssl_context: ssl.SSLContext | None,
                 timeout_s: float = 30.0) -> ReplayReport:
    """Send ``path`` to ``url``. ``speed`` multiplies the original pace; ``None`` is "max"."""
    report = ReplayReport()
    started = time.monotonic()
    timeout = aiohttp.ClientTimeout(total=timeout_s)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for _ in range(loops):
            origin_ts: float | None = None
            loop_start = time.monotonic()
            for batch in iter_batches(path, batch_size):
                if speed is not None:
                    ts = _ts(batch[0])
                    if ts is not None:
                        origin_ts = ts if origin_ts is None else origin_ts
                        due = loop_start + (ts - origin_ts) / speed
                        delay = due - time.monotonic()
                        if delay > 0:
                            await asyncio.sleep(delay)
                sent_at = time.monotonic()
                try:
                    async with session.post(
                        url, data=b"".join(batch), ssl=ssl_context,
                        headers=_headers(token, seq_of(batch[0]), seq_of(batch[-1])),
                    ) as resp:
                        await resp.read()
                        report.statuses[str(resp.status)] += 1
                        ok = 200 <= resp.status < 300
                except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                    report.statuses[type(exc).__name__] += 1
                    ok = False
                report.latencies.append(time.monotonic() - sent_at)
                report.batches += 1
                if ok:
                    report.records += len(batch)
                else:
                    report.failed_batches += 1
    report.elapsed = time.monotonic() - started
    return report
