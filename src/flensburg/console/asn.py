"""A second source for the network owner of IPv4 addresses: iptoasn.com (public domain).

DB-IP's ASN Lite database leaves out some addresses, often young or rarely announced
prefixes, which are just the kind scanners rent. iptoasn.com publishes a table built from the
routing tables every hour, dedicated to the public domain (PDDL 1.0). The console downloads the
IPv4 table once a week into ``data_dir`` and asks it only when DB-IP has no answer.

The table is kept in compact arrays (about half a million ranges, a few megabytes), searched
by bisection.
"""

from __future__ import annotations

import bisect
import gzip
import logging
import time
from array import array
from pathlib import Path

import aiohttp

log = logging.getLogger(__name__)

URL = "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz"
FILE = "ip2asn-v4-u32.tsv.gz"
REFRESH_S = 7 * 86400
MAX_DOWNLOAD = 64 * 1024 * 1024


class AsnFallback:
    def __init__(self, data_dir: Path, enabled: bool = True) -> None:
        self.data_dir = data_dir
        self.enabled = enabled
        self.starts = array("I")
        self.ends = array("I")
        self.asns = array("I")
        self.orgs = array("I")
        self.names: list[str] = []
        self.countries = bytearray()  # two letters for each range
        self.loaded_at = 0.0
        self.retry_at = 0.0
        self.error: str | None = None

    @property
    def path(self) -> Path:
        return self.data_dir / FILE

    def __len__(self) -> int:
        return len(self.starts)

    def due(self, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        now = time.time() if now is None else now
        if now < self.retry_at:
            return False
        try:
            age = now - self.path.stat().st_mtime
        except OSError:
            return True
        if not len(self):
            self.load()
        return age > REFRESH_S

    def load(self) -> bool:
        try:
            with gzip.open(self.path, "rt", encoding="utf-8", errors="replace") as fh:
                self.parse(fh)
        except (OSError, EOFError, ValueError) as exc:
            self.error = str(exc)
            return False
        self.loaded_at = time.time()
        log.info("network owners from iptoasn.com: %d ranges", len(self))
        return True

    def parse(self, lines) -> None:
        starts, ends, asns, orgs = array("I"), array("I"), array("I"), array("I")
        names: list[str] = []
        countries = bytearray()
        index: dict[str, int] = {}
        for line in lines:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            try:
                start, end, asn = int(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                continue
            if asn == 0:  # "Not routed"
                continue
            org = parts[4][:80]
            if org not in index:
                index[org] = len(names)
                names.append(org)
            starts.append(start)
            ends.append(end)
            asns.append(asn)
            orgs.append(index[org])
            cc = parts[3].encode("ascii", "replace")
            countries += cc if len(cc) == 2 and cc.isalpha() else b"??"
        self.starts, self.ends, self.asns, self.orgs, self.names = starts, ends, asns, orgs, names
        self.countries = countries

    def get(self, ip: str) -> tuple[int, str] | None:
        """(AS number, organisation) for an IPv4 address, or None."""
        i = self._find(ip)
        return None if i is None else (int(self.asns[i]), self.names[self.orgs[i]])

    def country(self, ip: str) -> str | None:
        """Where the network that announces an address is registered, as a country code."""
        i = self._find(ip)
        cc = "??" if i is None else self.countries[2 * i:2 * i + 2].decode("ascii")
        return None if cc == "??" else cc

    def _find(self, ip: str) -> int | None:
        parts = ip.split(".")
        if len(parts) != 4 or not len(self):
            return None
        try:
            n = (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
        except ValueError:
            return None
        i = bisect.bisect_right(self.starts, n) - 1
        if i < 0 or n > self.ends[i]:
            return None
        return i

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".part")
        try:
            async with session.get(URL, timeout=aiohttp.ClientTimeout(total=600)) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                size = 0
                with tmp.open("wb") as fh:
                    async for chunk in resp.content.iter_chunked(1 << 16):
                        size += len(chunk)
                        if size > MAX_DOWNLOAD:
                            raise ValueError("download too large")
                        fh.write(chunk)
            tmp.replace(self.path)
            self.error = None
        except (aiohttp.ClientError, TimeoutError, ValueError, OSError) as exc:
            self.error = str(exc) or type(exc).__name__
            log.warning("iptoasn.com: %s", self.error)
            tmp.unlink(missing_ok=True)
            self.retry_at = time.time() + 6 * 3600
            return
        self.load()
