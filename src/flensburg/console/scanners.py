"""Known Internet-wide research scanners: which organisation scans from an address."""

from __future__ import annotations

import bisect
import io
import ipaddress
import logging
import re
import tarfile
import time
from pathlib import Path

import aiohttp

from .config import ResearchConfig

log = logging.getLogger(__name__)

MAX_ARCHIVE = 32 * 1024 * 1024
MEMBER = re.compile(r"(?:^|/)cidr/([a-z0-9_-]+)_v[46]\.txt$")
CACHE_FILE = "research-scanners.tar.gz"


def parse_archive(data: bytes) -> dict[str, list[str]]:
    """Read ``cidr/<org>_v4.txt`` and ``_v6.txt`` from the collection's archive, nothing else."""
    out: dict[str, list[str]] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            if not member.isfile() or member.size > 4 * 1024 * 1024:
                continue
            m = MEMBER.search(member.name)
            if m is None or "/inactive/" in member.name:
                continue
            fh = tar.extractfile(member)
            if fh is None:
                continue
            text = fh.read().decode("utf-8", "replace")
            out.setdefault(m.group(1), []).extend(text.split())
    return out


class ResearchScanners:
    def __init__(self, cfg: ResearchConfig, data_dir: Path) -> None:
        self.cfg = cfg
        self.data_dir = data_dir
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.orgs: list[str] = []
        self.v6: list[tuple[ipaddress.IPv6Network, str]] = []
        self.organisations = 0
        self.entries = 0
        self.updated: float | None = None
        self.error: str | None = None
        self.retry_at = 0.0

    def load(self, by_org: dict[str, list[str]]) -> None:
        ranges: list[tuple[int, int, str]] = []
        v6: list[tuple[ipaddress.IPv6Network, str]] = []
        for org, tokens in by_org.items():
            for token in tokens:
                try:
                    net = ipaddress.ip_network(token, strict=False)
                except ValueError:
                    continue
                if net.version == 4:
                    ranges.append((int(net.network_address), int(net.broadcast_address), org))
                else:
                    v6.append((net, org))
        ranges.sort()
        self.starts = [r[0] for r in ranges]
        self.ends = [r[1] for r in ranges]
        self.orgs = [r[2] for r in ranges]
        self.v6 = v6
        self.organisations = len(by_org)
        self.entries = len(ranges) + len(v6)
        self.updated = time.time()
        self.error = None

    def match(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4:
            value = int(addr)
            i = bisect.bisect_right(self.starts, value) - 1
            # Ranges may overlap a little; look back a few entries.
            for j in range(i, max(-1, i - 8), -1):
                if self.starts[j] <= value <= self.ends[j]:
                    return self.orgs[j]
            return None
        for net, org in self.v6:
            if addr in net:
                return org
        return None

    def due(self, now: float | None = None) -> bool:
        if not self.cfg.enabled:
            return False
        now = time.time() if now is None else now
        if now < self.retry_at:
            return False
        return self.updated is None or now - self.updated >= self.cfg.refresh_h * 3600

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "organisations": self.organisations,
                "entries": self.entries, "updated": self.updated, "error": self.error,
                "license": "OpenFilters internet-scanners, Unlicense"}

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        cache = self.data_dir / CACHE_FILE
        try:
            async with session.get(self.cfg.url, headers={"User-Agent": "flensburg-console"},
                                   timeout=aiohttp.ClientTimeout(total=120)) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                chunks, size = [], 0
                async for chunk in resp.content.iter_chunked(1 << 16):
                    size += len(chunk)
                    if size > MAX_ARCHIVE:
                        raise ValueError("archive larger than 32 MiB")
                    chunks.append(chunk)
            data = b"".join(chunks)
            self.load(parse_archive(data))
            self.data_dir.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(data)
            log.info("research scanners: %d networks from %d organisations",
                     self.entries, self.organisations)
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError, tarfile.TarError) as exc:
            self.error = str(exc) or exc.__class__.__name__
            self.retry_at = time.time() + 600
            log.warning("research scanners: %s", self.error)
            if self.updated is None and cache.is_file():
                try:
                    self.load(parse_archive(cache.read_bytes()))
                    self.updated = cache.stat().st_mtime
                    self.error = f"{exc} (using the copy from the last download)"
                except (OSError, tarfile.TarError) as cached_exc:
                    log.warning("research scanners cache: %s", cached_exc)
