"""Runs the console: antenna clients, enrichment upkeep and the web server."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import socket
import sqlite3
import time
import urllib.parse

import aiohttp
from aiohttp import web

from .alerts import Alerts
from .asn import AsnFallback
from .config import ConsoleConfig
from .correlate import Correlator
from .geo import Geo
from .hub import Hub
from .ingest import AntennaClient
from .intel import Epss, Kev
from .ioc import IocStore
from .lookup import Lookups
from .memory import LongMemory
from .mirror import resolve
from .misp import MispSightings
from .networks import CloudRanges, TorExits
from .passwords import PwnedPasswords, antenna_tokens
from .practice import Practice
from .scanners import ResearchScanners
from .sql import SqlConsole
from .store import Store, run_store
from .tags import describe
from .tarpit import antenna_counters
from .tracked import TrackedActors
from .warninglists import WarningLists
from .watch import Entry, Watchlist, normalise
from .web import ConsoleWeb, load_users

log = logging.getLogger(__name__)

IOC_CHECK_S = 60
GEO_CHECK_S = 6 * 3600
START_WAIT_S = 180


class Console:
    def __init__(self, cfg: ConsoleConfig) -> None:
        self.cfg = cfg
        self.geo = Geo(cfg.geo, cfg.data_dir)
        self.asn_fallback = AsnFallback(cfg.data_dir, cfg.geo.enabled and cfg.geo.asn_fallback)
        self.geo.fallback = self.asn_fallback
        self.ioc = IocStore(cfg.ioc.all_feeds(), cfg.ioc.max_entries)
        self.research = ResearchScanners(cfg.research, cfg.data_dir)
        self.store = Store(cfg.history, cfg.data_dir)
        self.kev = Kev(cfg.data_dir, cfg.intel.kev)
        self.epss = Epss(cfg.data_dir, cfg.intel.epss)
        self.cloud = CloudRanges(cfg.data_dir, cfg.intel.cloud)
        self.cloud.load_cache()
        self.tor = TorExits(cfg.data_dir, cfg.intel.tor)
        self.warninglists = WarningLists(cfg.data_dir, cfg.intel.warninglists,
                                         cfg.intel.warninglists_extra)
        self.warninglists.load_cache()
        self.misp = MispSightings(cfg.misp)
        self.trend_alerted: set[tuple[str, int]] = set()
        self.alerting = Alerts(cfg.alerts, cfg.history.hours * 3600)
        self.correlator = Correlator(cfg.history.hours * 3600, cfg.correlation.max_sources,
                                     cfg.correlation.enabled)
        self.memory = LongMemory(cfg.memory, cfg.data_dir)
        if cfg.memory.enabled:
            self.correlator.first_of = self.memory.ip_first.get
            self.correlator.known_since = lambda: self.memory.earliest
        self.hub = Hub(self.geo, self.ioc, cfg.buffer, research=self.research, store=self.store,
                       alerts=self.alerting, alerts_keep=cfg.alerts.keep,
                       correlator=self.correlator,
                       memory=self.memory if cfg.memory.enabled else None,
                       cloud=self.cloud, tor=self.tor if cfg.intel.tor else None,
                       warninglists=self.warninglists)
        if self.misp.enabled:
            self.hub.misp = self.misp
        self.tracked = TrackedActors(self.store.db, self.store.lock)
        self.hub.tracked = self.tracked
        self.vnc_wordlist = 0
        self.vnc_queue: asyncio.Queue | None = None
        if cfg.vnc.wordlist_file is not None and cfg.vnc.cracks_per_source_hour:
            self.vnc_wordlist = self.hub.vnc.load_file(cfg.vnc.wordlist_file,
                                                       cfg.vnc.wordlist_max)
            if self.vnc_wordlist:
                self.vnc_queue = asyncio.Queue(maxsize=10_000)
                self.hub.vnc_queue = self.vnc_queue
                self.hub.vnc_dict_cap = cfg.vnc.cracks_per_source_hour
        self.hub.kev = self.kev
        self.watchlist = Watchlist(cfg.alerts.watch_repeat_min * 60)
        entries = [Entry(normalise(w.address), w.note, 0.0, fixed=True) for w in cfg.watch]
        fixed = {e.address for e in entries}
        if cfg.history.enabled:
            entries += [Entry(a, n, added) for a, n, added in self.store.watched()
                        if a not in fixed]
        self.watchlist.load(entries)
        self.hub.watchlist = self.watchlist
        self.critical: asyncio.Queue[dict] = asyncio.Queue(maxsize=100)
        if cfg.alerts.webhooks:
            self.hub.on_critical = self._queue_critical
        self.practice = Practice(cfg.practice, cfg.data_dir) if cfg.practice.enabled else None
        if self.practice is not None:
            self.practice.kev = self.kev
            self.practice.memory = self.memory if cfg.memory.enabled else None
            self.hub.practice = self.practice
        cursors = self.store.cursors()
        self.clients = [AntennaClient(src, self.hub.publish, self.hub.gap,
                                      resume=cursors.get(src.name))
                        for src in cfg.antennas]
        users = load_users(cfg.web.users_file) if cfg.web.users_file else None
        token = None
        if cfg.web.export_token_file is not None:
            token = cfg.web.export_token_file.read_text(encoding="utf-8").strip()
            if len(token) < 32:
                raise ValueError("web.export_token_file: the token needs at least 32 characters")
        self.web = ConsoleWeb(self.hub, title=cfg.title, max_clients=cfg.web.max_clients,
                              max_rate=cfg.web.max_rate, users=users, status=self.status,
                              store=self.store, lookups=Lookups(cfg.lookup),
                              correlator=self.correlator, kev=self.kev, epss=self.epss,
                              sql=SqlConsole(self.store.path,
                                             self.memory.path if cfg.memory.enabled else None)
                              if cfg.web.sql else None,
                              memory=self.memory if cfg.memory.enabled else None,
                              export_token=token, antennas=self.antenna_counters,
                              sources=self.antenna_sources,
                              cyberchef_url=cfg.web.cyberchef_url or None,
                              pwned=PwnedPasswords(cfg.lookup.pwned_passwords),
                              practice=self.practice, watchlist=self.watchlist)

    async def _tokens_loop(self) -> None:
        """Learn our antennas' names, addresses and host names, to spot passwords made for
        them. Waits a little for the antennas' status, then refreshes every six hours."""
        await asyncio.sleep(90)
        while True:
            names, addresses, hostnames = [], [], []
            for c in self.clients:
                names.append(c.src.name)
                if c.sensor_status and c.sensor_status.get("sensor"):
                    names.append(str(c.sensor_status["sensor"]))
                ip = await resolve(c.src.url)
                if ip:
                    addresses.append(ip)
                    try:
                        host = (await asyncio.to_thread(socket.gethostbyaddr, ip))[0]
                        hostnames.append(host)
                    except OSError:
                        pass
                host = urllib.parse.urlsplit(c.src.url).hostname
                if host and not host.replace(".", "").isdigit():
                    hostnames.append(host)
            self.hub.cred_tokens = antenna_tokens(names, addresses, hostnames)
            await asyncio.sleep(6 * 3600)

    def antenna_sources(self) -> list[dict]:
        return [{"name": c.src.name, "url": c.src.url, "status": c.sensor_status}
                for c in self.clients]

    def antenna_counters(self) -> dict[str, dict]:
        out = {}
        for c in self.clients:
            counters = antenna_counters(c.sensor_status)
            if counters is not None:
                out[c.src.name] = {**counters, "at": c.sensor_status_at}
        return out

    def status(self) -> dict:
        return {
            "antennas": [c.status() for c in self.clients],
            "ioc": self.ioc.status(),
            "geo": {"ready": self.geo.ready, "database": self.geo.database,
                    "attribution": self.geo.attribution},
            "gaps": self.hub.gaps,
            "today": self.hub.today if self.hub.today_day == int(time.time() // 86400) else {},
            "research": self.research.status(),
            "correlation": self.correlator.status(),
            "kev": self.kev.status(),
            "epss": self.epss.status(),
            "cloud": self.cloud.status(),
            "tor": self.tor.status(),
            "warninglists": self.warninglists.status(),
            "misp": self.misp.status(),
            "vnc": {"wordlist": self.vnc_wordlist,
                    "skipped": self.hub.vnc.dictionary_skipped,
                    "recovered_inline": self.hub.vnc.cracked,
                    "recovered_wordlist": self.hub.vnc.cracked_dict,
                    "pending": self.vnc_queue.qsize() if self.vnc_queue is not None else 0},
            "tracked": self.tracked.status(),
            "memory": self.memory.status(),
            "history": {"enabled": self.cfg.history.enabled, "hours": self.cfg.history.hours,
                        "reset": self.store.reset_reason or self.memory.reset_reason,
                        "max_mb": self.cfg.history.max_mb,
                        "mb": round(self.store.size_bytes() / 1048576, 1)},
            "alerts": {"enabled": self.cfg.alerts.enabled,
                       "warmup_min": self.cfg.alerts.warmup_min,
                       "suppressed": self.alerting.suppressed},
        }

    async def _geo_loop(self, session: aiohttp.ClientSession, first: asyncio.Event) -> None:
        self.geo.open()
        while True:
            if (self.cfg.geo.path is None and self.geo.stale()
                    and await self.geo.download_dbip(session)):
                self.geo.open()
            first.set()
            await asyncio.sleep(GEO_CHECK_S)

    async def _ioc_loop(self, session: aiohttp.ClientSession, first: asyncio.Event) -> None:
        cache = self.cfg.data_dir
        while True:
            for name in self.ioc.due():
                await self.ioc.fetch(session, name, cache)
            if self.research.due():
                await self.research.fetch(session)
            if self.kev.due():
                await self.kev.fetch(session)
            if self.epss.due():
                await self.epss.fetch(session)
            if self.cloud.due():
                await self.cloud.fetch(session)
            if self.tor.due():
                await self.tor.fetch(session)
            if self.warninglists.due():
                await self.warninglists.fetch(session)
            if self.asn_fallback.due():
                await self.asn_fallback.fetch(session)
            first.set()
            await asyncio.sleep(IOC_CHECK_S)

    async def _antennas(self, session: aiohttp.ClientSession, ready: list[asyncio.Event]) -> None:
        # Wait (a little) for geolocation and IoC lists, so the first records are enriched too.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(asyncio.gather(*(e.wait() for e in ready)), START_WAIT_S)
        await asyncio.gather(*(c.run(session) for c in self.clients),
                             *(c.poll_status(session) for c in self.clients))

    def _memory_tick(self, now: float) -> tuple[list, list, list]:
        """Count port-set patterns, raise new-pattern alerts, collect the day's lines.

        Runs on the event loop, like everything that feeds the correlation; only the database
        write goes to a thread."""
        cutoff = now - 86400
        port_sets = self.correlator.port_set_patterns(cutoff)
        self.memory.observe_port_sets(port_sets, now)
        threshold = self.cfg.memory.new_pattern_alert
        if threshold and self.cfg.alerts.enabled:
            sizes = {pid: (label, len(members), "ports")
                     for pid, (label, members, _) in port_sets.items()}
            for p in self.correlator.patterns.values():
                if p.last >= cutoff:
                    sizes[p.id] = (p.label, len(p.members), p.kind)
            for pid, (label, n, kind) in sizes.items():
                if (n >= threshold and pid not in self.memory.alerted
                        and self.memory.is_new(pid, now, self.cfg.memory.new_hours)):
                    self.memory.mark_alerted(pid)
                    self.hub.raise_alert({"type": "new_pattern", "pattern": pid, "kind": kind,
                                          "title": f"New pattern with {n} sources",
                                          "detail": label}, now)
        if self.cfg.memory.trend_alert and self.cfg.alerts.enabled:
            day = int(now // 86400)
            for row in self.memory.trends(now):
                key = (row["tag"], day)
                if not row["spike"] or key in self.trend_alerted:
                    continue
                self.trend_alerted.add(key)
                info = describe(row["tag"])
                self.hub.raise_alert({
                    "type": "trend", "tag": row["tag"],
                    "title": f"{info['name']}: {row['today']} sources today",
                    "detail": f"usually about {row['baseline']:g} a day ({info['about']})"},
                    now)
        return self.memory.collect()

    async def _memory_loop(self) -> None:
        last_retention = 0.0
        try:
            while True:
                await asyncio.sleep(60)
                now = time.time()
                rows = self._memory_tick(now)
                await asyncio.to_thread(self.memory.write, rows)
                if now - last_retention > 3600:
                    last_retention = now
                    await asyncio.to_thread(self.memory.enforce_retention, now)
        finally:
            with contextlib.suppress(Exception):
                self.memory.flush()

    def _queue_critical(self, alert: dict) -> None:
        with contextlib.suppress(asyncio.QueueFull):
            self.critical.put_nowait(alert)

    async def _tracked_loop(self) -> None:
        """Write tracked actors' members and days every half minute."""
        try:
            while True:
                await asyncio.sleep(30)
                rows = self.tracked.collect()
                await asyncio.to_thread(self.tracked.write, rows)
        finally:
            self.tracked.flush()

    async def _vnc_loop(self) -> None:
        """Crack queued VNC challenge/response pairs against the wordlist, one at a time and off
        the event loop. A recovered password is attached to its source and learned."""
        assert self.vnc_queue is not None
        while True:
            ip, challenge, response, t = await self.vnc_queue.get()
            found = await asyncio.to_thread(self.hub.vnc.crack_dictionary, challenge, response)
            if found is None:
                continue
            self.hub.vnc.learn(found)
            if self.correlator is not None:
                self.correlator.record_vnc_password(ip, found, t)

    async def _misp_loop(self, session: aiohttp.ClientSession) -> None:
        """Send the queued sightings to MISP every ``misp.interval_s``."""
        while True:
            await asyncio.sleep(self.cfg.misp.interval_s)
            await self.misp.send(session)

    async def _webhook_loop(self, session: aiohttp.ClientSession) -> None:
        """Post critical alerts to the configured webhooks, one at a time."""
        while True:
            alert = await self.critical.get()
            for hook in self.cfg.alerts.webhooks:
                try:
                    if hook.format == "ntfy":
                        kwargs: dict = {"data": (alert.get("detail") or "").encode(),
                                        "headers": {"Title": alert.get("title", "")[:200],
                                                    "Priority": "urgent",
                                                    "Tags": "rotating_light"}}
                    else:
                        kwargs = {"json": alert}
                    async with session.post(hook.url, timeout=aiohttp.ClientTimeout(total=10),
                                            **kwargs) as resp:
                        if resp.status >= 400:
                            log.warning("webhook %s: HTTP %d", hook.url, resp.status)
                except (aiohttp.ClientError, TimeoutError) as exc:
                    log.warning("webhook %s: %s", hook.url, exc)

    async def _practice_loop(self) -> None:
        assert self.practice is not None
        try:
            while True:
                await asyncio.sleep(60)
                await asyncio.to_thread(self.practice.flush)
        finally:
            with contextlib.suppress(Exception):
                self.practice.close()

    async def run(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        if self.practice is not None:
            try:
                self.practice.open()
            except sqlite3.DatabaseError as exc:
                log.warning("practice.db is unreadable, practice is off: %s", exc)
                self.practice = self.hub.practice = self.web.practice = None
        # The port opens first: reading a day of history back can take minutes on a small board,
        # and a health check that finds nothing listening would kill the console halfway,
        # every time. Until it is done the pages say so.
        self.web.loading = True
        runner = web.AppRunner(self.web.app(), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, self.cfg.web.host, self.cfg.web.port)
        await site.start()
        log.info("console on http://%s:%d, reading the history", self.cfg.web.host,
                 self.cfg.web.port)
        started = time.monotonic()
        try:
            await asyncio.to_thread(self.hub.restore)
        except sqlite3.DatabaseError as exc:
            # A damaged history must not keep the console down: start a new one.
            self.store.reset(exc)
            self.hub.buffer.clear()
            self.hub.alerts.clear()
        self.web.loading = False
        log.info("restored %d records and %d alerts in %.0f s", len(self.hub.buffer),
                 len(self.hub.alerts), time.monotonic() - started)

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop.set)

        async with aiohttp.ClientSession() as outside, aiohttp.ClientSession() as feeds:
            ready = [asyncio.Event(), asyncio.Event()]
            tasks = [asyncio.create_task(self._geo_loop(outside, ready[0])),
                     asyncio.create_task(self._ioc_loop(outside, ready[1])),
                     asyncio.create_task(self._antennas(feeds, ready)),
                     asyncio.create_task(run_store(self.store))]
            if self.cfg.memory.enabled:
                tasks.append(asyncio.create_task(self._memory_loop()))
            tasks.append(asyncio.create_task(self._tokens_loop()))
            if self.practice is not None:
                tasks.append(asyncio.create_task(self._practice_loop()))
            if self.cfg.alerts.webhooks:
                tasks.append(asyncio.create_task(self._webhook_loop(outside)))
            if self.misp.enabled:
                tasks.append(asyncio.create_task(self._misp_loop(outside)))
            tasks.append(asyncio.create_task(self._tracked_loop()))
            if self.vnc_queue is not None:
                tasks.append(asyncio.create_task(self._vnc_loop()))
            try:
                await stop.wait()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await runner.cleanup()
                self.store.close()
                self.memory.close()
