"""Per-source summaries and the list of recent scanners.

The :class:`Summarizer` watches every record on its way to the archive. For each time window
(aligned to the clock, ``summary.window_s`` long) it keeps one small entry per source address
and, when the window closes, emits one ``summary`` record per source. Memory is bounded: past
``summary.max_sources`` sources in a window, new ones are counted but not tracked.

The :class:`ScannerTable` remembers when each public source address was last seen, for
``/v1/scanners.txt``. It is rebuilt from the summaries in the archive after a restart.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from time import time

from .archive import Archive
from .pipeline import Pipeline
from .records import Record

#: Longest window ``/v1/scanners.txt`` can be asked for, and how long the table remembers.
SCANNER_MAX_AGE_S = 7 * 86400
SCANNER_MAX_ENTRIES = 200_000
CHECK_INTERVAL_S = 5.0


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


@dataclass
class SourceWindow:
    first_seen: float
    last_seen: float
    kinds: Counter = field(default_factory=Counter)
    ports: Counter = field(default_factory=Counter)
    ports_other: int = 0
    protocols: Counter = field(default_factory=Counter)
    modules: Counter = field(default_factory=Counter)
    tarpit_s: float = 0.0
    transports: set = field(default_factory=set)


class ScannerTable:
    """Last time each public address was seen, bounded in age and size."""

    def __init__(self, max_entries: int = SCANNER_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()

    def touch(self, address: str, ts: float) -> None:
        if not is_public(address):
            return
        previous = self._seen.pop(address, None)
        self._seen[address] = max(ts, previous or ts)
        while len(self._seen) > self.max_entries:
            self._seen.popitem(last=False)

    def prune(self, now: float) -> None:
        while self._seen:
            address, ts = next(iter(self._seen.items()))
            if now - ts <= SCANNER_MAX_AGE_S:
                break
            self._seen.popitem(last=False)

    def since(self, cutoff: float) -> list[str]:
        """Addresses seen at or after ``cutoff``, sorted."""
        addresses = [a for a, ts in self._seen.items() if ts >= cutoff]
        return sorted(addresses, key=lambda a: (ipaddress.ip_address(a).version,
                                                ipaddress.ip_address(a)))

    def merge(self, other: ScannerTable) -> None:
        for address, ts in other._seen.items():
            self.touch(address, ts)

    def __len__(self) -> int:
        return len(self._seen)

    def rebuild(self, archive: Archive, now: float) -> int:
        """Fill the table from the summaries still in the archive. Returns entries loaded."""
        loaded = 0
        after = 0
        while True:
            result = archive.read(after, 10_000, kinds=(b"summary",))
            if not result.lines:
                return loaded
            for line in result.lines:
                try:
                    record = json.loads(line)
                    seen = datetime.fromisoformat(record["detail"]["last_seen"]).timestamp()
                except (ValueError, KeyError, TypeError):
                    continue
                if now - seen <= SCANNER_MAX_AGE_S:
                    self.touch(record.get("src_ip", ""), seen)
                    loaded += 1
                after = record.get("seq", after)
            if len(result.lines) < 10_000:
                return loaded


class Summarizer:
    def __init__(self, pipeline: Pipeline, window_s: int, max_sources: int, max_ports: int,
                 scanners: ScannerTable | None = None, emit: bool = True) -> None:
        self.pipeline = pipeline
        self.window_s = window_s
        self.max_sources = max_sources
        self.max_ports = max_ports
        self.scanners = scanners
        #: False in "raw" mode: the scanner table is still kept, summaries are not written.
        self.emit = emit
        self.window_start = self._window_of(time())
        self.sources: dict[str, SourceWindow] = {}

    def _window_of(self, ts: float) -> float:
        return ts - ts % self.window_s

    # -- observer ---------------------------------------------------------------------------

    def observe(self, record: Record) -> None:
        if record.kind == "summary":
            return
        now = time()
        if self.scanners is not None:
            self.scanners.touch(record.src_ip, now)
        if not self.emit:
            return
        entry = self.sources.get(record.src_ip)
        if entry is None:
            if len(self.sources) >= self.max_sources:
                self.pipeline.counters["summary_sources_untracked"] += 1
                return
            entry = self.sources[record.src_ip] = SourceWindow(now, now)
        entry.last_seen = now
        entry.kinds[record.kind] += 1
        entry.transports.add(record.proto)
        if record.dst_port is not None:
            if record.dst_port in entry.ports or len(entry.ports) < self.max_ports:
                entry.ports[record.dst_port] += 1
            else:
                entry.ports_other += 1
        protocol = record.detail.get("protocol")
        if isinstance(protocol, str) and protocol not in ("empty", "unknown"):
            entry.protocols[protocol] += 1
        module = record.detail.get("module")
        if record.kind == "decoy" and isinstance(module, str):
            entry.modules[module] += 1
        duration = record.detail.get("duration_s")
        if record.kind == "tarpit_exit" and isinstance(duration, int | float):
            entry.tarpit_s += float(duration)

    # -- windows ----------------------------------------------------------------------------

    def close_window(self, now: float | None = None) -> int:
        """Emit the summaries of the current window and start the next. Returns how many."""
        now = time() if now is None else now
        start, end = self.window_start, self.window_start + self.window_s
        sources, self.sources = self.sources, {}
        self.window_start = self._window_of(now)
        for address, entry in sources.items():
            transports = sorted(entry.transports)
            detail = {
                "window_start": _iso(start),
                "window_end": _iso(end),
                "first_seen": _iso(entry.first_seen),
                "last_seen": _iso(entry.last_seen),
                "counts": dict(sorted(entry.kinds.items())),
                "ports": [p for p, _ in entry.ports.most_common()],
                "ports_truncated": entry.ports_other > 0,
                "ports_other_hits": entry.ports_other,
                "protocols": dict(sorted(entry.protocols.items())),
            }
            if entry.modules:
                detail["decoy_modules"] = dict(sorted(entry.modules.items()))
            if entry.tarpit_s:
                detail["tarpit_s"] = round(entry.tarpit_s, 1)
            self.pipeline.offer(Record(
                kind="summary",
                src_ip=address,
                proto=transports[0] if len(transports) == 1 else "mixed",
                sensor=self.pipeline.sensor,
                seq=self.pipeline.sequencer.next(),
                detail=detail,
            ))
        if self.scanners is not None:
            self.scanners.prune(now)
        return len(sources)

    async def run(self) -> None:
        while True:
            await asyncio.sleep(CHECK_INTERVAL_S)
            if time() >= self.window_start + self.window_s:
                emitted = self.close_window()
                self.pipeline.counters["summary_windows"] += 1
                self.pipeline.counters["summary_records"] += emitted
