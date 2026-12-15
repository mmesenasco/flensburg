"""Sightings to the operator's own MISP: which known indicators are active against a sensor.

A sensor that exposes no real service gives the cleanest sighting there is: every connection is
unsolicited. Each record whose interest level reaches ``misp.min_level`` (or that carries a
malicious tag) queues its source address; every ``misp.interval_s`` the console sends the queue
in one ``POST /sightings/add`` call with ``values``. MISP records a sighting only on attributes
it already has, so nothing new is published.

Off by default. Nothing goes anywhere else, and the antenna never makes the call: the console
does, from inside the network.
"""

from __future__ import annotations

import logging
import ssl
import time
from typing import Any

import aiohttp

from .config import MispConfig
from .tags import intent

log = logging.getLogger(__name__)


class MispSightings:
    def __init__(self, cfg: MispConfig) -> None:
        self.cfg = cfg
        self.key: str | None = None
        if cfg.enabled and cfg.key_file is not None:
            self.key = cfg.key_file.read_text(encoding="utf-8").strip() or None
        self.pending: dict[str, float] = {}  # address -> time of the latest record
        self.actor: dict[str, str] = {}  # address -> name of its tracked actor
        self.sent_at: dict[str, float] = {}  # address -> record time of its last sighting
        self.sent = 0
        self.batches = 0
        self.last: float | None = None
        self.error: str | None = None

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled and bool(self.key)

    def wanted(self, e: dict[str, Any]) -> bool:
        if not e.get("ip") or e.get("k") == "summary":
            return False
        if self.cfg.skip_research and e.get("rs"):
            return False
        # Backscatter comes from reflectors and victims, not from attackers.
        if (e.get("bs") or {}).get("type") in ("reflection", "spoofed"):
            return False
        if int(e.get("iv") or 0) >= self.cfg.min_level and self.cfg.min_level > 0:
            return True
        return any(intent(t) == "malicious" for t in e.get("tg") or ())

    def observe(self, e: dict[str, Any]) -> None:
        if not self.enabled or not self.wanted(e):
            return
        ip = str(e["ip"])
        t = float(e.get("t") or time.time())
        last = self.sent_at.get(ip)
        if last is not None and t - last < self.cfg.repeat_h * 3600:
            return
        if len(self.pending) < 100_000:
            self.pending[ip] = max(t, self.pending.get(ip, 0.0))
            ac = e.get("ac")
            if isinstance(ac, list) and len(ac) == 2:
                self.actor[ip] = str(ac[1])

    def batch(self) -> list[tuple[str, float]]:
        items = sorted(self.pending.items(), key=lambda kv: kv[1])[:self.cfg.max_per_batch]
        for ip, _ in items:
            self.pending.pop(ip, None)
        return items

    def bodies(self, items: list[tuple[str, float]]) -> list[dict[str, Any]]:
        """One call per source name: addresses of a tracked actor carry its name."""
        groups: dict[str, list[tuple[str, float]]] = {}
        for ip, t in items:
            name = self.actor.pop(ip, "")
            source = f"{self.cfg.source} ({name})"[:120] if name else self.cfg.source
            groups.setdefault(source, []).append((ip, t))
        return [{"values": [ip for ip, _ in group], "source": source, "type": "0",
                 "timestamp": int(max(t for _, t in group))}
                for source, group in groups.items()]

    def body(self, items: list[tuple[str, float]]) -> dict[str, Any]:
        return self.bodies(items)[0]

    def _ssl(self) -> ssl.SSLContext | bool:
        if not self.cfg.verify_tls:
            return False
        ctx = ssl.create_default_context(
            cafile=str(self.cfg.ca_file) if self.cfg.ca_file else None)
        return ctx

    async def send(self, session: aiohttp.ClientSession) -> None:
        items = self.batch()
        if not items:
            return
        url = self.cfg.url.rstrip("/") + "/sightings/add"
        headers = {"Authorization": self.key or "", "Accept": "application/json",
                   "Content-Type": "application/json", "User-Agent": "flensburg-console"}
        try:
            for body in self.bodies(items):
                async with session.post(url, json=body, headers=headers, ssl=self._ssl(),
                                        timeout=aiohttp.ClientTimeout(total=60)) as resp:
                    text = await resp.text()
                    # MISP answers 200 when at least one value matched, and an error message
                    # when none of them is an attribute it knows: not a failure here.
                    if resp.status >= 500 or resp.status in (401, 403, 404, 405):
                        raise ValueError(f"HTTP {resp.status}: {text[:160]}")
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            self.error = str(exc) or exc.__class__.__name__
            log.warning("MISP sightings: %s", self.error)
            for ip, t in items:  # try again next time
                self.pending.setdefault(ip, t)
            return
        now = time.time()
        for ip, t in items:  # in record time, like the check in observe()
            self.sent_at[ip] = t
        if len(self.sent_at) > 200_000:
            newest = max(self.sent_at.values())
            cutoff = newest - self.cfg.repeat_h * 3600
            self.sent_at = {k: v for k, v in self.sent_at.items() if v >= cutoff}
        self.sent += len(items)
        self.batches += 1
        self.last = now
        self.error = None

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "url": self.cfg.url if self.cfg.enabled else None,
                "pending": len(self.pending), "sent": self.sent, "batches": self.batches,
                "last": self.last, "error": self.error, "min_level": self.cfg.min_level}
