"""On-demand lookups of one source address (Shodan InternetDB), cached and rate limited."""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from typing import Any

import aiohttp

from .config import LookupConfig

INTERNETDB = "https://internetdb.shodan.io/{ip}"
FIELDS = ("ports", "hostnames", "tags", "vulns", "cpes")
MAX_ITEMS = 200


class LookupError_(Exception):
    """A lookup that cannot be done (not public, disabled, too many)."""


def _clean(data: Any) -> dict[str, list]:
    out: dict[str, list] = {}
    if not isinstance(data, dict):
        return out
    for key in FIELDS:
        value = data.get(key)
        if isinstance(value, list):
            out[key] = [v if isinstance(v, int) else str(v)[:200] for v in value[:MAX_ITEMS]
                        if isinstance(v, int | str)]
    return out


class Lookups:
    def __init__(self, cfg: LookupConfig) -> None:
        self.cfg = cfg
        self.cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self.calls: list[float] = []

    async def internetdb(self, session: aiohttp.ClientSession, ip: str) -> dict:
        if not self.cfg.internetdb:
            raise LookupError_("InternetDB lookups are switched off (lookup.internetdb)")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise LookupError_("not an address") from None
        if not addr.is_global:
            raise LookupError_("only public addresses are looked up")
        key = str(addr)
        now = time.time()
        hit = self.cache.get(key)
        if hit is not None and now - hit[0] < self.cfg.cache_h * 3600:
            self.cache.move_to_end(key)
            return {**hit[1], "cached": True, "fetched": hit[0]}
        self.calls = [t for t in self.calls if now - t < 60]
        if len(self.calls) >= self.cfg.per_minute:
            raise LookupError_("too many lookups this minute, try again shortly")
        self.calls.append(now)
        async with session.get(INTERNETDB.format(ip=key),
                               headers={"User-Agent": "flensburg-console"},
                               timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status == 404:
                result: dict = {"found": False}
            elif resp.status == 200:
                result = {"found": True, **_clean(await resp.json(content_type=None))}
            else:
                raise LookupError_(f"InternetDB answered HTTP {resp.status}")
        result["source"] = "Shodan InternetDB"
        self.cache[key] = (now, result)
        if len(self.cache) > self.cfg.cache_size:
            self.cache.popitem(last=False)
        return {**result, "cached": False, "fetched": now}
