"""Runs the console: antenna clients, enrichment upkeep and the web server."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

import aiohttp
from aiohttp import web

from .alerts import Alerts
from .config import ConsoleConfig
from .correlate import Correlator
from .geo import Geo
from .hub import Hub
from .ingest import AntennaClient
from .ioc import IocStore
from .lookup import Lookups
from .scanners import ResearchScanners
from .store import Store, run_store
from .web import ConsoleWeb, load_users

log = logging.getLogger(__name__)

IOC_CHECK_S = 60
GEO_CHECK_S = 6 * 3600
START_WAIT_S = 180


class Console:
    def __init__(self, cfg: ConsoleConfig) -> None:
        self.cfg = cfg
        self.geo = Geo(cfg.geo, cfg.data_dir)
        self.ioc = IocStore(cfg.ioc.all_feeds(), cfg.ioc.max_entries)
        self.research = ResearchScanners(cfg.research, cfg.data_dir)
        self.store = Store(cfg.history, cfg.data_dir)
        self.alerting = Alerts(cfg.alerts, cfg.history.hours * 3600)
        self.correlator = Correlator(cfg.history.hours * 3600, cfg.correlation.max_sources,
                                     cfg.correlation.enabled)
        self.hub = Hub(self.geo, self.ioc, cfg.buffer, research=self.research, store=self.store,
                       alerts=self.alerting, alerts_keep=cfg.alerts.keep,
                       correlator=self.correlator)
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
                              correlator=self.correlator,
                              export_token=token)

    def status(self) -> dict:
        return {
            "antennas": [c.status() for c in self.clients],
            "ioc": self.ioc.status(),
            "geo": {"ready": self.geo.ready, "database": self.geo.database,
                    "attribution": self.geo.attribution},
            "gaps": self.hub.gaps,
            "research": self.research.status(),
            "correlation": self.correlator.status(),
            "history": {"enabled": self.cfg.history.enabled, "hours": self.cfg.history.hours,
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
            first.set()
            await asyncio.sleep(IOC_CHECK_S)

    async def _antennas(self, session: aiohttp.ClientSession, ready: list[asyncio.Event]) -> None:
        # Wait (a little) for geolocation and IoC lists, so the first records are enriched too.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(asyncio.gather(*(e.wait() for e in ready)), START_WAIT_S)
        await asyncio.gather(*(c.run(session) for c in self.clients))

    async def run(self) -> None:
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(self.hub.restore)
        log.info("restored %d records and %d alerts", len(self.hub.buffer), len(self.hub.alerts))
        runner = web.AppRunner(self.web.app(), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, self.cfg.web.host, self.cfg.web.port)
        await site.start()
        log.info("console on http://%s:%d", self.cfg.web.host, self.cfg.web.port)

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
            try:
                await stop.wait()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await runner.cleanup()
                self.store.close()
