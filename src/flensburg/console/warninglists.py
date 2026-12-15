"""MISP warninglists: well-known addresses that change how a record reads.

The MISP project keeps lists of addresses that are often mistaken for threats: research
scanners, public DNS resolvers, sinkholes, VPN exits, data centres, mail senders. The lists are
CC0 or BSD-2-Clause; many collect data published by others, which keeps its own terms. They are
downloaded at runtime, one file per list, and never redistributed.

What each group means here:

- **scanner**: a research or attack-surface scanner the list names, used like the OpenFilters
  collection when that one does not know the address;
- **resolver**, **sinkhole**, **service**: a public DNS resolver, a sinkhole, a well-known
  service (CRL, "what is my IP", big mail senders). These do not scan anybody: a SYN "from" one
  of them is forged, and a UDP answer from a resolver is reflection;
- **vpn**: a VPN exit or iCloud Private Relay, where many people share one address;
- **hosting**: a data-centre network: a rented server rather than a home or an office.
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any

import aiohttp

from .networks import MAX_DOWNLOAD, RangeTable

log = logging.getLogger(__name__)

BASE_URL = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists"

SCANNERS = (
    "censys-scanning", "shodan-scanning", "shodan-nt-scanning", "binaryedge-scanning",
    "stretchoid-scanning", "stretchoid-nt-scanning", "leakix-scanning", "onyphe-nt-scanning",
    "rapid7-scanning", "rapid7-nt-scanning", "internet-census-nt-scanning",
    "shadowserver-nt-scanning", "ipinfo-scanning", "hunter-scanning", "fofa-scanning",
    "quake-scanning", "odin-scanning", "zoomeye-scanning", "netlas-scanning",
    "criminalip-scanning", "university-scanning", "a10networks-scanning",
    "tenableasm-scanning", "coalition-signals-intelligence-nt-scanning", "visionheight-scanning",
    "rootevidence-scanning", "modat-nt-scanning", "academyforinternetresearch-scanning",
    "mandiantasm-scanning", "alphastrike-scanning", "bitsight-scanning",
    "recordedfuture-scanning", "internettl-scanning", "zern-scanning", "leakix-scanning",
    "umich-cse-connection-attempts",
)
GROUPS: dict[str, tuple[str, ...]] = {
    "scanner": SCANNERS,
    "resolver": ("public-dns-v4", "public-dns-v6"),
    "sinkhole": ("sinkholes",),
    "service": ("crl-ip", "whats-my-ip", "smtp-sending-ips"),
    "vpn": ("vpn-ipv4", "vpn-ipv6", "icloud-private-relay"),
    "hosting": ("datacenter-ipv4", "datacenter-ipv6"),
}
GROUP_ABOUT = {
    "scanner": "Research or attack-surface scanner named by a MISP warninglist.",
    "resolver": "A public DNS resolver: it does not scan. A SYN from it is forged; a DNS answer "
                "from it is reflection.",
    "sinkhole": "A sinkhole run by researchers or law enforcement: it does not scan.",
    "service": "A well-known service (certificate revocation, \"what is my IP\", big mail "
               "senders): traffic from it is unexpected.",
    "vpn": "A VPN exit or iCloud Private Relay: many people share this address.",
    "hosting": "A data-centre network: a rented server rather than a home or an office.",
}
NAME = re.compile(r"^[a-z0-9_.-]{1,80}$")
SUFFIX = re.compile(r"(-nt)?-scanning$|-connection-attempts$")


def label_for(group: str, name: str, description: str = "") -> str:
    if group == "scanner":
        return SUFFIX.sub("", name)
    if name == "icloud-private-relay":
        return "iCloud Private Relay"
    return name


def parse_list(data: bytes) -> tuple[str, list[str]]:
    """(description, CIDRs) of one ``list.json``; only lists of addresses are read."""
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("type") not in ("cidr", "string", None):
        raise ValueError("not a list of addresses")
    items = [str(x).strip() for x in doc.get("list") or [] if isinstance(x, str | int)]
    return str(doc.get("description") or "")[:300], items


class WarningLists:
    def __init__(self, data_dir: Path, enabled: bool = True, extra: list[str] | None = None,
                 refresh_h: float = 24, base_url: str = BASE_URL) -> None:
        self.dir = data_dir / "warninglists"
        self.enabled = enabled
        self.base_url = base_url.rstrip("/")
        self.refresh_s = refresh_h * 3600
        self.lists: dict[str, str] = {}  # list name -> group
        for group, names in GROUPS.items():
            for name in names:
                self.lists.setdefault(name, group)
        for name in extra or ():
            if NAME.match(name):
                self.lists.setdefault(name, "other")
        self.entries: dict[str, list[str]] = {}
        self.descriptions: dict[str, str] = {}
        self.tables: dict[str, RangeTable] = {}
        self.errors: dict[str, str] = {}
        self.updated: float | None = None
        self.retry_at = 0.0
        self.loaded_cache = False

    def match(self, ip: str) -> dict[str, str]:
        """{group: label} of the lists that hold ``ip``."""
        if not self.enabled or not self.tables:
            return {}
        out = {}
        for group, table in self.tables.items():
            label = table.match(ip)
            if label:
                out[group] = label
        return out

    def _rebuild(self) -> None:
        by_group: dict[str, list[tuple[str, str]]] = {}
        for name, cidrs in self.entries.items():
            group = self.lists.get(name, "other")
            label = label_for(group, name, self.descriptions.get(name, ""))
            by_group.setdefault(group, []).extend((c, label) for c in cidrs)
        tables = {}
        for group, entries in by_group.items():
            table = RangeTable()
            if table.load(entries):
                tables[group] = table
        self.tables = tables

    def _load(self, name: str, data: bytes) -> None:
        description, cidrs = parse_list(data)
        if not cidrs:
            raise ValueError("empty list")
        self.entries[name] = cidrs
        self.descriptions[name] = description

    def load_cache(self) -> None:
        self.loaded_cache = True
        if not self.enabled:
            return
        for name in self.lists:
            path = self.dir / f"{name}.json"
            if path.is_file():
                try:
                    self._load(name, path.read_bytes())
                except (OSError, ValueError) as exc:
                    log.warning("warninglist %s cache: %s", name, exc)
        self._rebuild()

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return self.enabled and now >= self.retry_at and (
            self.updated is None or now - self.updated >= self.refresh_s)

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        if not self.loaded_cache:
            self.load_cache()
        failed = False
        self.dir.mkdir(parents=True, exist_ok=True)
        for name in self.lists:
            try:
                url = f"{self.base_url}/{name}/list.json"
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
                data = b"".join(chunks)
                self._load(name, data)
                (self.dir / f"{name}.json").write_bytes(data)
                self.errors.pop(name, None)
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
                failed = True
                self.errors[name] = str(exc) or exc.__class__.__name__
        if self.errors:
            log.warning("warninglists: %d of %d lists failed (%s)", len(self.errors),
                        len(self.lists), ", ".join(sorted(self.errors)[:5]))
        self._rebuild()
        self.updated = time.time()
        if failed:
            self.retry_at = time.time() + 3600

    def status(self) -> dict[str, Any]:
        groups: dict[str, int] = {}
        for name, cidrs in self.entries.items():
            group = self.lists.get(name, "other")
            groups[group] = groups.get(group, 0) + len(cidrs)
        return {"enabled": self.enabled, "lists": len(self.entries), "wanted": len(self.lists),
                "groups": groups, "updated": self.updated, "errors": self.errors,
                "license": "MISP warninglists (CC0 or BSD-2-Clause); data from many sources, "
                           "each with its own terms"}


def describe_group(group: str, label: str) -> tuple[str, str]:
    """(name, sentence) for the tag ``network:<group>``."""
    names = {"resolver": "Public DNS resolver", "sinkhole": "Sinkhole",
             "service": "Well-known service", "vpn": "VPN or relay", "hosting": "Data centre",
             "scanner": "Research scanner", "other": "Warninglist"}
    return f"{names.get(group, group)}: {label}", GROUP_ABOUT.get(group, "")
