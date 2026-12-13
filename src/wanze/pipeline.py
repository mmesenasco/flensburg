"""Bounded hand-off from the capture side to the writers.

Capture never waits: when the queue is full the record is dropped and counted. Writers drain
the queue and write each record to every enabled sink.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Protocol, TextIO

from .records import Record, Sequencer


class Sink(Protocol):
    def write(self, line: str) -> None: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class StreamSink:
    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def write(self, line: str) -> None:
        self._stream.write(line + "\n")

    def flush(self) -> None:
        self._stream.flush()

    def close(self) -> None:
        self.flush()


class FileSink:
    """Append-only JSON Lines file with one rotation (``.1``) when it reaches ``max_bytes``."""

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._path = path
        self._max = max_bytes
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("a", encoding="ascii")
        self._size = self._fh.tell()

    def write(self, line: str) -> None:
        data = line + "\n"
        if self._size + len(data) > self._max:
            self._rotate()
        self._fh.write(data)
        self._size += len(data)

    def _rotate(self) -> None:
        self._fh.close()
        self._path.replace(self._path.with_name(self._path.name + ".1"))
        self._fh = self._path.open("a", encoding="ascii")
        self._size = 0

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()


class Pipeline:
    def __init__(self, sensor: str, queue_max: int, sinks: list[Sink],
                 sequencer: Sequencer | None = None) -> None:
        self.sensor = sensor
        self.queue: asyncio.Queue[Record] = asyncio.Queue(maxsize=queue_max)
        self.sinks = sinks
        self.sequencer = sequencer or Sequencer()
        self.counters: Counter[str] = Counter()

    def offer(self, record: Record) -> bool:
        """Queue ``record`` without waiting. Returns ``False`` if it was dropped."""
        try:
            self.queue.put_nowait(record)
        except asyncio.QueueFull:
            self.counters["dropped_queue_full"] += 1
            return False
        self.counters[f"queued_{record.kind}"] += 1
        return True

    async def run_writer(self, flush_interval: float = 1.0) -> None:
        loop = asyncio.get_running_loop()
        last_flush = loop.time()
        while True:
            record = await self.queue.get()
            line = record.to_json()
            for sink in self.sinks:
                sink.write(line)
            self.counters["written"] += 1
            if loop.time() - last_flush >= flush_interval or self.queue.empty():
                for sink in self.sinks:
                    sink.flush()
                last_flush = loop.time()

    def close(self) -> None:
        for sink in self.sinks:
            with contextlib.suppress(OSError, ValueError):
                sink.close()

    def stats_line(self) -> str:
        counters = dict(sorted(self.counters.items()))
        data = {"event": "stats", "queue": self.queue.qsize(), **counters}
        return json.dumps(data, separators=(",", ":"))

    async def run_stats(self, interval: float, stream: TextIO = sys.stderr) -> None:
        while True:
            await asyncio.sleep(interval)
            stream.write(self.stats_line() + "\n")
            stream.flush()
