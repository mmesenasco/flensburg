"""Geolocation of source addresses from MaxMind-format databases."""

from __future__ import annotations

import datetime as dt
import gzip
import logging
import shutil
from collections import OrderedDict
from pathlib import Path
from typing import Any

import aiohttp

from .config import GeoConfig

log = logging.getLogger(__name__)

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
DBIP_ATTRIBUTION = '<a href="https://db-ip.com">IP Geolocation by DB-IP</a> (CC BY 4.0)'
DBIP_FILE = "dbip-city-lite.mmdb"
DBIP_ASN_FILE = "dbip-asn-lite.mmdb"
MAX_DOWNLOAD = 512 * 1024 * 1024


class Geo:
    """Looks up country, coordinates and network owner of an address, with a small cache."""

    def __init__(self, cfg: GeoConfig, data_dir: Path) -> None:
        self.cfg = cfg
        self.data_dir = data_dir
        self._city: Any = None
        self._asn: Any = None
        self._cache: OrderedDict[str, dict[str, Any] | None] = OrderedDict()
        self.attribution: str | None = None
        self.fallback: Any = None  # asn.AsnFallback, for addresses DB-IP's ASN data leaves out
        self.database: str | None = None

    @property
    def ready(self) -> bool:
        return self._city is not None

    def open(self) -> bool:
        """Open the configured or downloaded database; False when none is available."""
        if not self.cfg.enabled:
            return False
        try:
            import maxminddb
        except ImportError:
            log.warning("geolocation needs 'maxminddb' (pip install 'flensburg[console]')")
            return False
        path = self.cfg.path or (self.data_dir / DBIP_FILE)
        if not path.is_file():
            return False
        old = self._city
        self._city = maxminddb.open_database(str(path))
        if old is not None:
            old.close()
        asn_path = self.cfg.asn_path or (None if self.cfg.path else self.data_dir / DBIP_ASN_FILE)
        if asn_path is not None and asn_path.is_file():
            old_asn = self._asn
            self._asn = maxminddb.open_database(str(asn_path))
            if old_asn is not None:
                old_asn.close()
        self._cache.clear()
        self.database = path.name
        self.attribution = self.cfg.attribution if self.cfg.path else DBIP_ATTRIBUTION
        log.info("geolocation from %s", path)
        return True

    def lookup(self, ip: str) -> dict[str, Any] | None:
        if self._city is None:
            return None
        if ip in self._cache:
            self._cache.move_to_end(ip)
            return self._cache[ip]
        result = self._lookup(ip)
        self._cache[ip] = result
        if len(self._cache) > self.cfg.cache_size:
            self._cache.popitem(last=False)
        return result

    def _lookup(self, ip: str) -> dict[str, Any] | None:
        try:
            rec = self._city.get(ip)
        except ValueError:
            return None
        if not isinstance(rec, dict):
            rec = {}
        out: dict[str, Any] = {}
        country = rec.get("country") or {}
        if country.get("iso_code"):
            out["cc"] = country["iso_code"]
            out["country"] = (country.get("names") or {}).get("en", country["iso_code"])
        city = (rec.get("city") or {}).get("names") or {}
        if city.get("en"):
            out["city"] = city["en"]
        loc = rec.get("location") or {}
        if loc.get("latitude") is not None and loc.get("longitude") is not None:
            out["lat"] = round(float(loc["latitude"]), 3)
            out["lon"] = round(float(loc["longitude"]), 3)
        if self._asn is not None:
            try:
                asn = self._asn.get(ip)
            except ValueError:
                asn = None
            if isinstance(asn, dict):
                if asn.get("autonomous_system_number"):
                    out["asn"] = int(asn["autonomous_system_number"])
                if asn.get("autonomous_system_organization"):
                    out["org"] = str(asn["autonomous_system_organization"])[:80]
        if "asn" not in out and self.fallback is not None:
            found = self.fallback.get(ip)
            if found:
                out["asn"], out["org"] = found
                out["asn_src"] = "iptoasn"
        return out or None

    async def download_dbip(self, session: aiohttp.ClientSession) -> bool:
        """Fetch this month's (or last month's) DB-IP Lite city and ASN databases."""
        if not self.cfg.enabled or self.cfg.path is not None or self.cfg.download != "dbip":
            return False
        self.data_dir.mkdir(parents=True, exist_ok=True)
        city = await self._download(session, "city", self.data_dir / DBIP_FILE)
        if self.cfg.asn_path is None:
            await self._download(session, "asn", self.data_dir / DBIP_ASN_FILE)
        return city

    async def _download(self, session: aiohttp.ClientSession, kind: str, target: Path) -> bool:
        today = dt.date.today()
        last = (today.replace(day=1) - dt.timedelta(days=1))
        for month in (today.strftime("%Y-%m"), last.strftime("%Y-%m")):
            url = DBIP_URL.format(kind=kind, month=month)
            tmp = target.with_suffix(".gz.part")
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=600)) as resp:
                    if resp.status != 200:
                        continue
                    size = 0
                    with tmp.open("wb") as fh:
                        async for chunk in resp.content.iter_chunked(1 << 16):
                            size += len(chunk)
                            if size > MAX_DOWNLOAD:
                                raise ValueError("download too large")
                            fh.write(chunk)
                out = target.with_suffix(".part")
                with gzip.open(tmp, "rb") as src, out.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                out.replace(target)
                log.info("downloaded DB-IP Lite %s %s", kind, month)
                return True
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError, EOFError) as exc:
                log.warning("DB-IP %s download %s failed: %s", kind, month, exc)
            finally:
                tmp.unlink(missing_ok=True)
        return False

    def stale(self, max_age_days: int = 35) -> bool:
        target = self.data_dir / DBIP_FILE
        if not target.is_file():
            return True
        age = dt.datetime.now().timestamp() - target.stat().st_mtime
        return age > max_age_days * 86400
