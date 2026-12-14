"""What kind of network an address is in: a cloud provider's, or a Tor exit relay.

Cloud providers publish their address ranges; the Tor Project publishes the exit relays. Both
are downloaded at run time from their publishers and kept in ``data_dir`` for the next start.
"""

from __future__ import annotations

import bisect
import csv
import io
import ipaddress
import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import aiohttp

log = logging.getLogger(__name__)

MAX_DOWNLOAD = 32 * 1024 * 1024


class RangeTable:
    """Networks with a label; the label of the most specific match wins."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.labels: list[str] = []
        self.v6: list[tuple[ipaddress.IPv6Network, str]] = []

    def load(self, entries: list[tuple[str, str]]) -> int:
        v4: list[tuple[int, int, str]] = []
        v6: list[tuple[ipaddress.IPv6Network, str]] = []
        for cidr, label in entries:
            try:
                net = ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                continue
            if net.version == 4:
                v4.append((int(net.network_address), int(net.broadcast_address), label))
            else:
                v6.append((net, label))
        v4.sort()
        self.starts = [r[0] for r in v4]
        self.ends = [r[1] for r in v4]
        self.labels = [r[2] for r in v4]
        # Longest prefix first, so the first IPv6 match is the most specific.
        self.v6 = sorted(v6, key=lambda x: -x[0].prefixlen)
        return len(v4) + len(v6)

    def match(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6:
            for net, label in self.v6:
                if addr in net:
                    return label
            return None
        value = int(addr)
        i = bisect.bisect_right(self.starts, value) - 1
        best: tuple[int, str] | None = None
        # Ranges overlap (a region inside a provider-wide range): look back a little and keep
        # the narrowest one that holds the address.
        for j in range(i, max(-1, i - 64), -1):
            if self.starts[j] <= value <= self.ends[j]:
                size = self.ends[j] - self.starts[j]
                if best is None or size < best[0]:
                    best = (size, self.labels[j])
        return best[1] if best else None


# -- cloud providers ----------------------------------------------------------------------------

def _aws(data: bytes) -> list[tuple[str, str]]:
    doc = json.loads(data)
    seen: dict[str, str] = {}
    for p in doc.get("prefixes", []) + doc.get("ipv6_prefixes", []):
        cidr = p.get("ip_prefix") or p.get("ipv6_prefix")
        if cidr:
            # The same range is listed once per service (AMAZON, EC2...): keep one line.
            seen.setdefault(cidr, f"AWS {p.get('region', '')}".strip())
    return list(seen.items())


def _gcp(data: bytes) -> list[tuple[str, str]]:
    doc = json.loads(data)
    return [(p.get("ipv4Prefix") or p.get("ipv6Prefix") or "",
             f"Google Cloud {p.get('scope', '')}".strip()) for p in doc.get("prefixes", [])]


def _oracle(data: bytes) -> list[tuple[str, str]]:
    doc = json.loads(data)
    out = []
    for region in doc.get("regions", []):
        name = f"Oracle Cloud {region.get('region', '')}".strip()
        for c in region.get("cidrs", []) + region.get("ipv6_cidrs", []):
            out.append((c.get("cidr", ""), name))
    return out


def _geofeed(provider: str) -> Callable[[bytes], list[tuple[str, str]]]:
    """RFC 8805 geofeeds: prefix, country, region, city, postal code."""
    def parse(data: bytes) -> list[tuple[str, str]]:
        out = []
        for row in csv.reader(io.StringIO(data.decode("utf-8", "replace"))):
            if not row or row[0].startswith("#"):
                continue
            place = ", ".join(x for x in (row[3] if len(row) > 3 else "",
                                          row[1] if len(row) > 1 else "") if x)
            out.append((row[0], f"{provider} {place}".strip()))
        return out
    return parse


PROVIDERS: dict[str, tuple[str, Callable[[bytes], list[tuple[str, str]]]]] = {
    "aws": ("https://ip-ranges.amazonaws.com/ip-ranges.json", _aws),
    "gcp": ("https://www.gstatic.com/ipranges/cloud.json", _gcp),
    "oracle": ("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", _oracle),
    "digitalocean": ("https://digitalocean.com/geo/google.csv", _geofeed("DigitalOcean")),
    "linode": ("https://geoip.linode.com/", _geofeed("Akamai Linode")),
}


async def _download(session: aiohttp.ClientSession, url: str) -> bytes:
    async with session.get(url, headers={"User-Agent": "flensburg-console"},
                           timeout=aiohttp.ClientTimeout(total=120)) as resp:
        if resp.status != 200:
            raise ValueError(f"HTTP {resp.status}")
        chunks, size = [], 0
        async for chunk in resp.content.iter_chunked(1 << 16):
            size += len(chunk)
            if size > MAX_DOWNLOAD:
                raise ValueError("larger than 32 MiB")
            chunks.append(chunk)
    return b"".join(chunks)


class CloudRanges:
    """Address ranges published by cloud providers."""

    def __init__(self, data_dir: Path, providers: list[str], refresh_h: float = 24) -> None:
        self.data_dir = data_dir
        self.providers = [p for p in providers if p in PROVIDERS]
        self.refresh_s = refresh_h * 3600
        self.table = RangeTable()
        self.entries: dict[str, list[tuple[str, str]]] = {}
        self.errors: dict[str, str] = {}
        self.updated: float | None = None
        self.retry_at = 0.0
        self.loaded_cache = False

    def match(self, ip: str) -> str | None:
        return self.table.match(ip) if self.entries else None

    def _rebuild(self) -> None:
        self.table.load([e for entries in self.entries.values() for e in entries])

    def load_cache(self) -> None:
        self.loaded_cache = True
        for name in self.providers:
            path = self.data_dir / f"cloud-{name}.dat"
            if path.is_file():
                try:
                    self.entries[name] = PROVIDERS[name][1](path.read_bytes())
                except (OSError, ValueError) as exc:
                    log.warning("cloud ranges %s cache: %s", name, exc)
        self._rebuild()

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return bool(self.providers) and now >= self.retry_at and (
            self.updated is None or now - self.updated >= self.refresh_s)

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        if not self.loaded_cache:
            self.load_cache()
        failed = False
        for name in self.providers:
            url, parse = PROVIDERS[name]
            try:
                data = await _download(session, url)
                entries = parse(data)
                if not entries:
                    raise ValueError("no ranges in the file")
                self.entries[name] = entries
                self.errors.pop(name, None)
                self.data_dir.mkdir(parents=True, exist_ok=True)
                (self.data_dir / f"cloud-{name}.dat").write_bytes(data)
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
                failed = True
                self.errors[name] = str(exc) or exc.__class__.__name__
                log.warning("cloud ranges %s: %s", name, self.errors[name])
        self._rebuild()
        self.updated = time.time()
        if failed:
            self.retry_at = time.time() + 3600

    def status(self) -> dict[str, Any]:
        return {"providers": {n: len(self.entries.get(n, [])) for n in self.providers},
                "updated": self.updated, "errors": self.errors,
                "license": "ranges published by each provider"}


class TorExits:
    """Exit relays listed by the Tor Project."""

    URL = "https://check.torproject.org/torbulkexitlist"
    CACHE = "tor-exits.txt"

    def __init__(self, data_dir: Path, enabled: bool = True, refresh_h: float = 3) -> None:
        self.data_dir = data_dir
        self.enabled = enabled
        self.refresh_s = refresh_h * 3600
        self.exits: frozenset[str] = frozenset()
        self.updated: float | None = None
        self.error: str | None = None
        self.retry_at = 0.0
        self.loaded_cache = False

    def load(self, data: bytes) -> None:
        found = set()
        for token in data.decode("utf-8", "replace").split():
            try:
                found.add(str(ipaddress.ip_address(token)))
            except ValueError:
                continue
        self.exits = frozenset(found)

    def match(self, ip: str) -> bool:
        return ip in self.exits

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return self.enabled and now >= self.retry_at and (
            self.updated is None or now - self.updated >= self.refresh_s)

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        cache = self.data_dir / self.CACHE
        if not self.loaded_cache:
            self.loaded_cache = True
            if cache.is_file():
                self.load(cache.read_bytes())
        try:
            data = await _download(session, self.URL)
            self.load(data)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(data)
            self.updated = time.time()
            self.error = None
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            self.error = str(exc) or exc.__class__.__name__
            self.retry_at = time.time() + 1800
            log.warning("Tor exits: %s", self.error)

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "exits": len(self.exits), "updated": self.updated,
                "error": self.error, "license": "Tor Project exit list"}
