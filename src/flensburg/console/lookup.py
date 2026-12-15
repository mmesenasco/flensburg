"""On-demand lookups of one source address (Shodan InternetDB), cached and rate limited."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from collections import OrderedDict
from typing import Any

import aiohttp

from .config import LookupConfig

INTERNETDB = "https://internetdb.shodan.io/{ip}"
URLHAUS_HOST = "https://urlhaus-api.abuse.ch/v1/host/"
RIPESTAT = "https://stat.ripe.net/data/{call}/data.json"
HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$|^[0-9.]{7,15}$")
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
        self.dns_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self.dns_calls: list[float] = []
        self.urlhaus_key: str | None = None
        if cfg.urlhaus_key_file is not None:
            self.urlhaus_key = cfg.urlhaus_key_file.read_text(encoding="utf-8").strip() or None
        self.urlhaus_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self.urlhaus_calls: list[float] = []
        self.ripe_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self.ripe_calls: list[float] = []

    async def rdns(self, ip: str) -> dict:
        """PTR name of a public address, and whether that name resolves back to it."""
        if not self.cfg.rdns:
            raise LookupError_("reverse DNS is switched off (lookup.rdns)")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise LookupError_("not an address") from None
        if not addr.is_global:
            raise LookupError_("only public addresses are looked up")
        key = str(addr)
        now = time.time()
        hit = self.dns_cache.get(key)
        if hit is not None and now - hit[0] < self.cfg.cache_h * 3600:
            return {**hit[1], "cached": True}
        self.dns_calls = [t for t in self.dns_calls if now - t < 60]
        if len(self.dns_calls) >= self.cfg.per_minute:
            raise LookupError_("too many lookups this minute, try again shortly")
        self.dns_calls.append(now)
        loop = asyncio.get_running_loop()
        result: dict = {"name": None, "confirmed": False}
        try:
            name, _ = await asyncio.wait_for(
                loop.getnameinfo((key, 0), socket.NI_NAMEREQD), timeout=5)
            result["name"] = name[:253]
            infos = await asyncio.wait_for(loop.getaddrinfo(name, None), timeout=5)
            result["confirmed"] = any(info[4][0] == key for info in infos)
        except (OSError, TimeoutError, UnicodeError):
            pass
        self.dns_cache[key] = (now, result)
        if len(self.dns_cache) > self.cfg.cache_size:
            self.dns_cache.popitem(last=False)
        return {**result, "cached": False}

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

    async def urlhaus(self, session: aiohttp.ClientSession, host: str) -> dict:
        """What URLhaus knows about a server named in a payload."""
        if not self.urlhaus_key:
            raise LookupError_("URLhaus needs an abuse.ch Auth-Key (lookup.urlhaus_key_file)")
        host = host.strip().lower().strip(".")
        if not HOST_RE.match(host):
            raise LookupError_("not a host name or IPv4 address")
        now = time.time()
        hit = self.urlhaus_cache.get(host)
        if hit is not None and now - hit[0] < min(self.cfg.cache_h, 6) * 3600:
            return {**hit[1], "cached": True}
        self.urlhaus_calls = [t for t in self.urlhaus_calls if now - t < 60]
        if len(self.urlhaus_calls) >= self.cfg.per_minute:
            raise LookupError_("too many lookups this minute, try again shortly")
        self.urlhaus_calls.append(now)
        async with session.post(URLHAUS_HOST, data={"host": host},
                                headers={"Auth-Key": self.urlhaus_key,
                                         "User-Agent": "flensburg-console"},
                                timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status in (401, 403):
                raise LookupError_("URLhaus refused the Auth-Key")
            if resp.status != 200:
                raise LookupError_(f"URLhaus answered HTTP {resp.status}")
            data = await resp.json(content_type=None)
        result = parse_urlhaus(data if isinstance(data, dict) else {})
        self.urlhaus_cache[host] = (now, result)
        if len(self.urlhaus_cache) > self.cfg.cache_size:
            self.urlhaus_cache.popitem(last=False)
        return {**result, "cached": False}

    async def ripestat(self, session: aiohttp.ClientSession, ip: str) -> dict:
        """Routing facts about an address from RIPEstat: the announced prefix and its origin,
        how long it has been announced, RPKI validity and the abuse contact."""
        if not self.cfg.ripestat:
            raise LookupError_("RIPEstat lookups are switched off (lookup.ripestat)")
        addr = _public(ip)
        now = time.time()
        hit = self.ripe_cache.get(addr)
        if hit is not None and now - hit[0] < self.cfg.cache_h * 3600:
            return {**hit[1], "cached": True}
        self.ripe_calls = [t for t in self.ripe_calls if now - t < 60]
        if len(self.ripe_calls) >= self.cfg.per_minute:
            raise LookupError_("too many lookups this minute, try again shortly")
        self.ripe_calls.append(now)

        async def call(name: str, **params: str) -> dict:
            url = RIPESTAT.format(call=name)
            async with session.get(url, params={**params, "sourceapp": "flensburg-console"},
                                   headers={"User-Agent": "flensburg-console"},
                                   timeout=aiohttp.ClientTimeout(total=20)) as resp:
                if resp.status != 200:
                    raise LookupError_(f"RIPEstat {name} answered HTTP {resp.status}")
                body = await resp.json(content_type=None)
            data = body.get("data") if isinstance(body, dict) else None
            return data if isinstance(data, dict) else {}

        # One part failing (RIPEstat's abuse-contact finder answers 500 at times) must not
        # hide the others: show what came, and say what did not.
        overview, abuse = await asyncio.gather(call("prefix-overview", resource=addr),
                                               call("abuse-contact-finder", resource=addr),
                                               return_exceptions=True)
        if isinstance(overview, BaseException) and isinstance(abuse, BaseException):
            raise overview if isinstance(overview, LookupError_) else LookupError_(
                f"RIPEstat: {overview}")
        missing = [str(x) for x in (overview, abuse) if isinstance(x, BaseException)]
        result = parse_prefix_overview(overview if isinstance(overview, dict) else {})
        result["abuse"] = ([str(a)[:120] for a in abuse.get("abuse_contacts") or []][:5]
                           if isinstance(abuse, dict) else [])
        if missing:
            result["missing"] = missing
        prefix, asn = result.get("prefix"), result.get("asn")
        if prefix:
            extra = [call("routing-status", resource=prefix)]
            if asn:
                extra.append(call("rpki-validation", resource=f"AS{asn}", prefix=prefix))
            done = await asyncio.gather(*extra, return_exceptions=True)
            status = done[0] if isinstance(done[0], dict) else {}
            first = status.get("first_seen") or {}
            result["first_seen"] = first.get("time") if isinstance(first, dict) else None
            vis = (status.get("visibility") or {}).get("v4") or {}
            if isinstance(vis, dict) and vis.get("total_ris_peers"):
                result["visibility"] = round(100 * vis.get("ris_peers_seeing", 0)
                                             / vis["total_ris_peers"])
            if len(done) > 1 and isinstance(done[1], dict):
                result["rpki"] = done[1].get("status")
        result["source"] = "RIPEstat"
        if not result.get("missing"):  # a partial answer is asked again next time
            self.ripe_cache[addr] = (now, result)
        if len(self.ripe_cache) > self.cfg.cache_size:
            self.ripe_cache.popitem(last=False)
        return {**result, "cached": False}


def parse_urlhaus(data: dict) -> dict:
    status = str(data.get("query_status", ""))
    if status == "no_results":
        return {"found": False, "source": "abuse.ch URLhaus"}
    if status != "ok":
        raise LookupError_(f"URLhaus: {status or 'unexpected answer'}")
    urls = [u for u in data.get("urls") or [] if isinstance(u, dict)]
    threats = sorted({str(u.get("threat")) for u in urls if u.get("threat")})
    tags = sorted({str(t) for u in urls for t in (u.get("tags") or []) if t})[:20]
    online = sum(1 for u in urls if u.get("url_status") == "online")
    return {"found": True, "source": "abuse.ch URLhaus",
            "reference": str(data.get("urlhaus_reference", ""))[:200] or None,
            "first_seen": str(data.get("firstseen", ""))[:40] or None,
            "url_count": data.get("url_count") if isinstance(data.get("url_count"), int)
            else len(urls),
            "online": online, "threats": threats[:10], "tags": tags,
            "urls": [{"url": str(u.get("url", ""))[:300], "status": u.get("url_status"),
                      "added": str(u.get("date_added", ""))[:40],
                      "tags": [str(t) for t in (u.get("tags") or [])][:8]} for u in urls[:10]]}

def parse_prefix_overview(data: dict) -> dict:
    asns = [a for a in data.get("asns") or [] if isinstance(a, dict)]
    first = asns[0] if asns else {}
    return {"prefix": data.get("resource") if data.get("announced") else None,
            "announced": bool(data.get("announced")),
            "asn": first.get("asn"), "holder": str(first.get("holder") or "")[:160] or None,
            "origins": len(asns),
            "block": str((data.get("block") or {}).get("desc") or "")[:160] or None}


def _public(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise LookupError_("not an address") from None
    if not addr.is_global:
        raise LookupError_("only public addresses are looked up")
    return str(addr)
