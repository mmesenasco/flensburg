"""IoC lists: which feeds list a given source address."""

from __future__ import annotations

import bisect
import ipaddress
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp

from .config import IocFeed

log = logging.getLogger(__name__)

MAX_FEED_BYTES = 64 * 1024 * 1024


@dataclass
class FeedState:
    feed: IocFeed
    addresses: frozenset[int] = frozenset()
    # IPv4 networks as sorted, non-overlapping (start, end) ranges.
    starts: list[int] = field(default_factory=list)
    ends: list[int] = field(default_factory=list)
    v6: tuple[ipaddress.IPv6Network, ...] = ()
    scores: dict[int, int] = field(default_factory=dict)  # "scored" lists: IPv4 -> score
    entries: int = 0
    updated: float | None = None
    error: str | None = None
    retry_at: float = 0.0


def parse_feed(text: str, fmt: str) -> tuple[set[int], list[tuple[int, int]], list, dict]:
    """Return single IPv4 addresses, IPv4 ranges, IPv6 networks and scores found in a feed."""
    singles: set[int] = set()
    ranges: list[tuple[int, int]] = []
    v6: list[ipaddress.IPv6Network] = []
    scores: dict[int, int] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        score = None
        if fmt == "spamhaus-json":
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            token = obj.get("cidr") if isinstance(obj, dict) else None
            if not isinstance(token, str):
                continue
        else:
            fields = line.replace(",", " ").replace(";", " ").split()
            token = fields[0]
            if fmt == "scored":
                if len(fields) < 2 or not fields[1].isdigit():
                    continue
                score = int(fields[1])
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.version == 6:
            v6.append(net)
        elif net.prefixlen == 32:
            value = int(net.network_address)
            if score is not None:
                scores[value] = max(score, scores.get(value, 0))
            else:
                singles.add(value)
        else:
            ranges.append((int(net.network_address), int(net.broadcast_address)))
    return singles, ranges, v6, scores


def merge_ranges(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    ranges.sort()
    starts: list[int] = []
    ends: list[int] = []
    for start, end in ranges:
        if ends and start <= ends[-1] + 1:
            ends[-1] = max(ends[-1], end)
        else:
            starts.append(start)
            ends.append(end)
    return starts, ends


class IocStore:
    def __init__(self, feeds: list[IocFeed], max_entries: int) -> None:
        self.states = {f.name: FeedState(f) for f in feeds}
        self.max_entries = max_entries

    def load_text(self, name: str, text: str) -> None:
        state = self.states[name]
        singles, ranges, v6, scores = parse_feed(text, state.feed.format)
        total = len(singles) + len(ranges) + len(v6) + len(scores)
        if total > self.max_entries:
            raise ValueError(f"{total} entries, more than ioc.max_entries")
        state.addresses = frozenset(singles)
        state.starts, state.ends = merge_ranges(ranges)
        state.v6 = tuple(v6)
        state.scores = scores
        state.entries = total
        state.updated = time.time()
        state.error = None

    def match(self, ip: str) -> list[str]:
        return self.lookup(ip)[0]

    def lookup(self, ip: str) -> tuple[list[str], int | None]:
        """Feeds that list ``ip``, and its highest score in "scored" feeds (or None)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return [], None
        hits: list[str] = []
        best: int | None = None
        if addr.version == 4:
            value = int(addr)
            for name, state in self.states.items():
                if state.scores:
                    score = state.scores.get(value)
                    if score is not None:
                        best = score if best is None else max(best, score)
                        if score >= state.feed.min_score:
                            hits.append(name)
                        continue
                if value in state.addresses:
                    hits.append(name)
                    continue
                i = bisect.bisect_right(state.starts, value) - 1
                if i >= 0 and state.ends[i] >= value:
                    hits.append(name)
        else:
            for name, state in self.states.items():
                if any(addr in net for net in state.v6):
                    hits.append(name)
        return hits, best

    def status(self) -> list[dict]:
        return [
            {"name": s.feed.name, "entries": s.entries, "updated": s.updated, "error": s.error,
             "license": s.feed.license, "refresh_h": s.feed.refresh_h,
             "min_score": s.feed.min_score if s.feed.format == "scored" else None}
            for s in self.states.values()
        ]

    def due(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        return [name for name, s in self.states.items()
                if now >= s.retry_at
                and (s.updated is None or now - s.updated >= s.feed.refresh_h * 3600)]

    async def fetch(self, session: aiohttp.ClientSession, name: str, cache_dir: Path) -> None:
        state = self.states[name]
        feed = state.feed
        headers = {"User-Agent": "flensburg-console"}
        if feed.header and feed.key_file:
            headers[feed.header] = feed.key_file.read_text(encoding="utf-8").strip()
        cache = cache_dir / f"ioc-{name}.txt"
        try:
            async with session.get(feed.url, headers=headers,
                                   timeout=aiohttp.ClientTimeout(total=120)) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                chunks, size = [], 0
                async for chunk in resp.content.iter_chunked(1 << 16):
                    size += len(chunk)
                    if size > MAX_FEED_BYTES:
                        raise ValueError("feed larger than 64 MiB")
                    chunks.append(chunk)
                body = b"".join(chunks)
            text = body.decode("utf-8", "replace")
            self.load_text(name, text)
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache.write_text(text, encoding="utf-8")
            log.info("IoC feed %s: %d entries", name, state.entries)
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            state.error = str(exc) or exc.__class__.__name__
            state.retry_at = time.time() + 300
            log.warning("IoC feed %s: %s", name, state.error)
            if state.updated is None and cache.is_file():
                # Use the last good copy until the feed answers again.
                self.load_text(name, cache.read_text(encoding="utf-8"))
                state.updated = cache.stat().st_mtime
                state.error = f"{exc} (using the copy from the last download)"
