"""The most recent records in memory, for live streams.

Streams follow the archive with a cursor like any consumer. To avoid scanning segment files
several times a second, the last ``stream_buffer`` records are also kept here as ready-made
JSON lines; a stream falls back to the archive only when its cursor is older than the buffer.
"""

from __future__ import annotations

import asyncio
import bisect
from collections import deque

from .records import Record


class RecentRecords:
    def __init__(self, maxlen: int) -> None:
        self._seqs: deque[int] = deque(maxlen=maxlen)
        self._lines: deque[bytes] = deque(maxlen=maxlen)
        self._kinds: deque[str] = deque(maxlen=maxlen)
        self._waiters: list[asyncio.Future] = []

    def add(self, record: Record, line: str) -> None:
        self._seqs.append(record.seq)
        self._lines.append(line.encode("ascii") + b"\n")
        self._kinds.append(record.kind)
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    @property
    def last_seq(self) -> int | None:
        return self._seqs[-1] if self._seqs else None

    def covers(self, after: int) -> bool:
        """True when every record after ``after`` that still exists is in the buffer."""
        return bool(self._seqs) and after + 1 >= self._seqs[0]

    def since(self, after: int, limit: int, kinds: tuple[str, ...] | None = None) -> list[bytes]:
        seqs = list(self._seqs)  # snapshot: the deques may grow meanwhile
        start = bisect.bisect_right(seqs, after)
        lines = list(self._lines)[start:]
        record_kinds = list(self._kinds)[start:]
        if kinds is not None:
            lines = [line for line, kind in zip(lines, record_kinds, strict=True)
                     if kind in kinds]
        return lines[:limit]

    async def wait(self, timeout: float) -> bool:
        """Wait for a new record, at most ``timeout`` seconds. Returns True if one arrived."""
        waiter = asyncio.get_running_loop().create_future()
        self._waiters.append(waiter)
        try:
            await asyncio.wait_for(waiter, timeout)
            return True
        except TimeoutError:
            return False
        finally:
            if waiter in self._waiters:
                self._waiters.remove(waiter)
