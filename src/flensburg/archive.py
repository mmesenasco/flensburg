"""Ring archive of records on disk.

Records are appended to JSON Lines segment files named after their first sequence number
(``seg-00000000000000000042.jsonl``). A new segment starts when the current one reaches
``segment_max_bytes`` or is an hour old. Whole segments are removed when they are older than the
retention window or when the archive exceeds ``max_bytes``; the records removed that way are
counted. After a restart, numbering resumes after the last stored record.
"""

from __future__ import annotations

import bisect
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

_SEQ = re.compile(rb'"seq":(\d+)')
_NAME = re.compile(r"^seg-(\d{20})\.jsonl$")

SEGMENT_MAX_AGE_S = 3600
#: Most bytes a single read may return, whatever the requested limit.
READ_MAX_BYTES = 16 * 1024**2


def seq_of(line: bytes) -> int | None:
    match = _SEQ.search(line, 0, 64)
    return int(match.group(1)) if match else None


@dataclass
class Segment:
    first_seq: int
    path: Path
    size: int
    created: float


@dataclass
class ReadResult:
    lines: list[bytes]
    #: True when records the caller asked for are no longer in the archive.
    gap: bool
    first_seq: int | None
    last_seq: int | None


class Archive:
    def __init__(self, path: Path, retention_days: int, max_bytes: int,
                 segment_max_bytes: int = 8 * 1024**2) -> None:
        self.path = path
        self.retention_s = retention_days * 86400
        self.max_bytes = max_bytes
        self.segment_max_bytes = min(segment_max_bytes, max(max_bytes // 4, 1024**2))
        self.segments: list[Segment] = []
        self.last_seq: int | None = None
        self.dropped_records = 0
        self._fh = None
        path.mkdir(parents=True, exist_ok=True)
        self._load()

    # -- startup -----------------------------------------------------------------------------

    def _load(self) -> None:
        for entry in sorted(self.path.iterdir()):
            match = _NAME.match(entry.name)
            if not match or not entry.is_file():
                continue
            stat = entry.stat()
            self.segments.append(Segment(int(match.group(1)), entry, stat.st_size, stat.st_mtime))
        while self.segments:
            last = self.segments[-1]
            self._repair_tail(last)
            self.last_seq = self._last_seq_in(last.path)
            if self.last_seq is not None:
                break
            last.path.unlink(missing_ok=True)  # empty or unreadable segment
            self.segments.pop()

    @staticmethod
    def _repair_tail(segment: Segment) -> None:
        """Cut a partial last line left by a crash."""
        with segment.path.open("rb+") as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            if end == 0:
                return
            pos = max(0, end - 65536)
            fh.seek(pos)
            tail = fh.read()
            if tail.endswith(b"\n"):
                return
            cut = tail.rfind(b"\n")
            new_end = pos + cut + 1 if cut >= 0 else 0
            fh.truncate(new_end)
            segment.size = new_end

    @staticmethod
    def _last_seq_in(path: Path) -> int | None:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            fh.seek(max(0, end - 65536))
            lines = fh.read().splitlines()
        for line in reversed(lines):
            seq = seq_of(line)
            if seq is not None:
                return seq
        return None

    @property
    def next_seq(self) -> int:
        return (self.last_seq or 0) + 1

    @property
    def first_seq(self) -> int | None:
        return self.segments[0].first_seq if self.segments else None

    @property
    def total_bytes(self) -> int:
        return sum(s.size for s in self.segments)

    # -- writing (Sink interface) ------------------------------------------------------------

    def write(self, line: str) -> None:
        data = line.encode("ascii") + b"\n"
        seq = seq_of(data)
        if seq is None:
            raise ValueError("record without a sequence number")
        current = self.segments[-1] if self.segments else None
        if (self._fh is None or current is None
                or current.size + len(data) > self.segment_max_bytes
                or time.time() - current.created > SEGMENT_MAX_AGE_S):
            self._start_segment(seq)
            current = self.segments[-1]
        self._fh.write(data)
        current.size += len(data)
        self.last_seq = seq

    def _start_segment(self, first_seq: int) -> None:
        if self._fh is not None:
            self._fh.close()
        path = self.path / f"seg-{first_seq:020d}.jsonl"
        self._fh = path.open("ab")
        self.segments.append(Segment(first_seq, path, self._fh.tell(), time.time()))

    def flush(self) -> None:
        if self._fh is not None:
            self._fh.flush()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    # -- retention ---------------------------------------------------------------------------

    def enforce_retention(self, now: float | None = None) -> int:
        """Remove expired or excess segments. Returns the number of segments removed."""
        now = time.time() if now is None else now
        removed = 0
        while len(self.segments) > 1:
            oldest, following = self.segments[0], self.segments[1]
            try:
                mtime = oldest.path.stat().st_mtime
            except FileNotFoundError:
                mtime = 0.0
            too_old = now - mtime > self.retention_s
            too_big = self.total_bytes > self.max_bytes
            if not (too_old or too_big):
                break
            oldest.path.unlink(missing_ok=True)
            self.dropped_records += following.first_seq - oldest.first_seq
            self.segments.pop(0)
            removed += 1
        return removed

    # -- reading -----------------------------------------------------------------------------

    def read(self, after: int, limit: int, kinds: tuple[bytes, ...] | None = None) -> ReadResult:
        """Return up to ``limit`` records with ``seq > after``, oldest first.

        With ``kinds``, only records of those kinds are returned (``limit`` counts those).
        """
        needles = tuple(b'"kind":"' + kind + b'"' for kind in kinds) if kinds else None
        self.flush()
        segments = list(self.segments)
        if not segments:
            return ReadResult([], False, None, self.last_seq)
        first = segments[0].first_seq
        gap = after + 1 < first
        start_seq = max(after + 1, first)
        firsts = [s.first_seq for s in segments]
        index = max(0, bisect.bisect_right(firsts, start_seq) - 1)

        lines: list[bytes] = []
        size = 0
        for segment in segments[index:]:
            try:
                fh = segment.path.open("rb")
            except FileNotFoundError:  # removed by retention meanwhile
                gap = True
                continue
            with fh:
                for line in fh:
                    if not line.endswith(b"\n"):
                        break  # being written right now
                    seq = seq_of(line)
                    if seq is None or seq < start_seq:
                        continue
                    if needles is not None and not any(n in line[:160] for n in needles):
                        continue
                    lines.append(line)
                    size += len(line)
                    if len(lines) >= limit or size >= READ_MAX_BYTES:
                        return ReadResult(lines, gap, first, self.last_seq)
        return ReadResult(lines, gap, first, self.last_seq)
