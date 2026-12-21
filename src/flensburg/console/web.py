"""The console web application: one page, a status API and a live stream for browsers."""

from __future__ import annotations

import asyncio
import base64
import calendar
import csv
import functools
import hashlib
import hmac
import html
import io
import ipaddress
import itertools
import json
import re
import secrets
import time
import urllib.parse
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from .. import __version__
from .actors import MAX_MEMBERS as MAX_DOSSIER
from .actors import Actors, merge_servers
from .correlate import KINDS, Analysis, Correlator, Investigations, pattern_id
from .filters import FilterError, Filters
from .hub import Hub
from .intel import SIGNATURES, Epss, Kev
from .knowledge import glossary, scanner_cards
from .lookup import LookupError_, Lookups
from .memory import LongMemory
from .mirror import compare, resolve
from .passwords import PwnedPasswords
from .passwords import analyse as analyse_passwords
from .sql import QueryError, SqlConsole
from .store import Store, check_note
from .tags import VERDICTS, describe
from .tarpit import analyse as analyse_tarpit
from .tracked import ANCHOR_KINDS as TRACK_ANCHOR_KINDS
from .tracked import TrackedError
from .watch import normalise as watch_normalise

BATCH_S = 0.25
BURST_S = 20
MAX_BATCH = 2000
MAX_BACKLOG = 60_000
EXPORT_CHUNK = 2000  # records per piece of an export
SOURCE_RECORDS = 2000
KEEPALIVE_S = 15.0
STATIC = Path(str(resources.files(__package__) / "static"))

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
       "connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")


# --- passwords -----------------------------------------------------------------------------

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            dklen=32)
    enc = base64.b64encode
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${enc(salt).decode()}${enc(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r),
                             p=int(p), dklen=len(expected), maxmem=64 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


def load_users(path: Path) -> dict[str, str]:
    users = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        user, _, stored = line.partition(":")
        if user and stored:
            users[user] = stored
    if not users:
        raise ValueError(f"{path} has no users")
    return users


# --- application ---------------------------------------------------------------------------

class ConsoleWeb:
    def __init__(self, hub: Hub, *, title: str, max_clients: int, max_rate: int,
                 users: dict[str, str] | None = None, status: Any = None,
                 store: Store | None = None, lookups: Lookups | None = None,
                 export_token: str | None = None, correlator: Correlator | None = None,
                 memory: LongMemory | None = None, kev: Kev | None = None,
                 sql: SqlConsole | None = None, epss: Epss | None = None,
                 antennas: Callable[[], dict[str, dict]] | None = None,
                 sources: Callable[[], list[dict]] | None = None,
                 cyberchef_url: str | None = None,
                 pwned: PwnedPasswords | None = None, practice: Any = None,
                 watchlist: Any = None) -> None:
        self.practice = practice
        self.watchlist = watchlist
        self.hub = hub
        self.title = title
        self.max_clients = max_clients
        self.max_rate = max_rate
        self._campaigns: dict[str, tuple[float, Any]] = {}  # pattern -> when, what memory said
        self.loading = False  # set by the app while the history is read back
        self.users = users
        self.status_fn = status or (lambda: {})
        self.store = store
        self.lookups = lookups
        self.export_token = export_token
        self.correlator = correlator
        self.memory = memory
        self.kev = kev
        self.sql = sql
        self.epss = epss
        self.antennas = antennas
        self.sources = sources
        self.cyberchef_url = cyberchef_url
        self.pwned = pwned
        self.mirror_cache: tuple[float, dict] | None = None
        self.sql_running = asyncio.Semaphore(2)
        self.clients = 0
        self._verified: dict[str, float] = {}
        self._session: aiohttp.ClientSession | None = None

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._security])
        app.router.add_get("/", self.index)
        app.router.add_get("/healthz", self.healthz)
        app.router.add_get("/api/status", self.status)
        app.router.add_get("/api/stream", self.stream)
        app.router.add_get("/api/alerts", self.alerts)
        app.router.add_get("/api/views", self.list_views)
        app.router.add_put("/api/views/{name}", self.put_view)
        app.router.add_delete("/api/views/{name}", self.delete_view)
        app.router.add_get("/api/lookup/{ip}", self.lookup)
        app.router.add_get("/api/source/{ip}", self.source)
        app.router.add_get("/api/patterns", self.list_patterns)
        app.router.add_get("/api/patterns/{id}", self.pattern)
        app.router.add_get("/api/patterns/{id}/timing", self.timing)
        app.router.add_get("/api/compare/sources", self.compare_sources)
        app.router.add_get("/api/similar/{ip}", self.similar)
        app.router.add_get("/api/watch", self.watch_list)
        app.router.add_put("/api/watch", self.watch_add)
        app.router.add_delete("/api/watch", self.watch_remove)
        app.router.add_get("/api/practice", self.practice_summary)
        app.router.add_get("/api/practice/cases/{id}", self.practice_case)
        app.router.add_post("/api/practice/cases/{id}", self.practice_answer)
        app.router.add_post("/api/practice/cases/{id}/skip", self.practice_skip)
        app.router.add_post("/api/practice/missions/{id}", self.practice_mission)
        app.router.add_get("/api/infrastructure/{ip}", self.infrastructure)
        app.router.add_get("/api/compare/patterns", self.compare_patterns)
        app.router.add_get("/api/network", self.network)
        app.router.add_get("/api/rdns/{ip}", self.rdns)
        app.router.add_get("/api/notes", self.list_notes)
        app.router.add_get("/api/exploits", self.exploits)
        app.router.add_get("/api/knowledge", self.knowledge)
        app.router.add_get("/api/tarpit", self.tarpit)
        app.router.add_get("/api/trends", self.trends)
        app.router.add_get("/api/mirror", self.mirror)
        app.router.add_get("/api/timeline", self.timeline)
        app.router.add_get("/api/passwords", self.passwords)
        app.router.add_get("/api/tags", self.tag_info)
        app.router.add_get("/api/curiosities", self.curiosities)
        app.router.add_get("/api/analysis/campaigns", self.campaigns)
        app.router.add_get("/api/actors", self.actors)
        app.router.add_get("/api/actors/dossier", self.actor_dossier)
        app.router.add_get("/api/tracked", self.tracked_list)
        app.router.add_post("/api/tracked", self.tracked_create)
        app.router.add_get("/api/tracked/{id:\\d+}", self.tracked_detail)
        app.router.add_patch("/api/tracked/{id:\\d+}", self.tracked_update)
        app.router.add_delete("/api/tracked/{id:\\d+}", self.tracked_delete)
        app.router.add_get("/api/analysis/ports", self.port_matrix)
        app.router.add_get("/api/analysis/scanners", self.undeclared)
        app.router.add_get("/api/analysis/rhythm", self.rhythm)
        app.router.add_get("/api/analysis/exploits", self.exploit_timeline)
        app.router.add_get("/api/urlhaus/{host}", self.urlhaus)
        app.router.add_get("/api/ripestat/{ip}", self.ripestat)
        app.router.add_get("/api/credentials", self.credentials)
        app.router.add_get("/api/changes", self.changes)
        app.router.add_get("/api/sql/schema", self.sql_schema)
        app.router.add_post("/api/sql", self.sql_query)
        app.router.add_put("/api/notes/{target}", self.put_note)
        app.router.add_get("/api/export/events.{fmt:csv|json|jsonl}", self.export_events)
        app.router.add_get("/api/export/ips.txt", self.export_ips)
        app.router.add_static("/static/", STATIC, show_index=False)
        app.on_cleanup.append(self._close)
        return app

    async def _close(self, app: web.Application) -> None:
        if self._session is not None:
            await self._session.close()

    def _token_ok(self, request: web.Request) -> bool:
        token = request.query.get("token", "")
        return (self.export_token is not None and request.path == "/api/export/ips.txt"
                and hmac.compare_digest(token.encode(), self.export_token.encode()))

    def _authorized(self, request: web.Request) -> bool:
        if self.users is None:
            return True
        header = request.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            return False
        stored = self.users.get(user)
        if stored is None:
            return False
        # scrypt is slow on purpose; remember a good answer for a few minutes per header.
        key = hashlib.sha256(header.encode()).hexdigest()
        now = time.monotonic()
        if self._verified.get(key, 0) > now:
            return True
        if not verify_password(password, stored):
            return False
        if len(self._verified) > 256:
            self._verified.clear()
        self._verified[key] = now + 300
        return True

    @web.middleware
    async def _security(self, request: web.Request, handler: Any) -> web.StreamResponse:
        if (request.path != "/healthz" and not self._token_ok(request)
                and not self._authorized(request)):
            raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Basic realm="console"'})
        if request.method not in ("GET", "HEAD") and \
                request.headers.get("X-Requested-With") != "flensburg":
            # A header a cross-site form cannot set: changes only come from the page itself.
            raise web.HTTPForbidden(text="missing X-Requested-With")
        if self.loading and request.path != "/healthz" and \
                not request.path.startswith("/static/"):
            # The history is being read in another thread: nothing may look at it yet.
            response: web.StreamResponse = self._loading_page(request)
        else:
            response = await handler(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    def _loading_page(self, request: web.Request) -> web.Response:
        headers = {"Retry-After": "5", "Cache-Control": "no-store"}
        if request.path != "/":
            return web.Response(status=503, text="reading the history back, try again in a moment",
                                headers=headers)
        title = html.escape(self.title)
        return web.Response(status=503, content_type="text/html", headers=headers, text=(
            f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>'
            '<noscript><meta http-equiv="refresh" content="5"></noscript>'
            '<link rel="stylesheet" href="/static/app.css"></head><body><main class="loading">'
            f'<img src="/static/logo.svg" alt="" width="40" height="40"><h1>{title}</h1>'
            "<p>Reading the history back after a restart. The console opens by itself when it is "
            "done, usually within a couple of minutes.</p>"
            '<progress id="loading-bar" max="100" aria-label="History read"></progress>'
            '<p id="loading-state" role="status"></p></main>'
            f'<script src="/static/loading.js?v={_asset_hash("loading.js")}"></script>'
            "</body></html>"))

    async def index(self, request: web.Request) -> web.Response:
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        page = page.replace("{{title}}", html.escape(self.title)).replace("{{version}}",
                                                                           __version__)
        # Browsers keep static files; a new image must not run with yesterday's script.
        for name in ("app.js", "app.css", "logo.svg"):
            page = page.replace(f'"/static/{name}"', f'"/static/{name}?v={_asset_hash(name)}"')
        return web.Response(text=page, content_type="text/html",
                            headers={"Cache-Control": "no-store"})

    async def healthz(self, request: web.Request) -> web.Response:
        if not self.loading:
            return web.json_response({"ok": True})
        return web.json_response({"ok": True, "loading": True, "progress": self.hub.progress()})

    async def status(self, request: web.Request) -> web.Response:
        body = dict(self.status_fn())
        body.update({"version": __version__, "title": self.title, "clients": self.clients,
                     "total": self.hub.total, "buffered": len(self.hub.buffer),
                     "max_rate": self.max_rate, "export_token": self.export_token is not None,
                     "lookups": bool(self.lookups and self.lookups.cfg.internetdb),
                     "rdns": bool(self.lookups and self.lookups.cfg.rdns),
                     "urlhaus": bool(self.lookups and self.lookups.urlhaus_key),
                     "ripestat": bool(self.lookups and self.lookups.cfg.ripestat),
                     "cyberchef": self.cyberchef_url,
                     "memory": self.memory is not None})
        if self.hub.correlator is not None:
            body["blocked"] = self.hub.correlator.blocked()
        return web.json_response(body)

    # -- live stream ----------------------------------------------------------------------

    def _first(self, backlog: int, after: int) -> list[str]:
        if self.store is not None and self.store.cfg.enabled and backlog > len(self.hub.buffer):
            self.store.flush()
            lines = self.store.recent(backlog)
        else:
            lines = self.hub.backlog(backlog)
        if after:
            lines = [ln for ln in lines if json.loads(ln)["id"] > after]
        return lines

    async def stream(self, request: web.Request) -> web.StreamResponse:
        try:
            backlog = max(0, min(int(request.query.get("backlog", "2000")), MAX_BACKLOG))
            after = int(request.query.get("after", "0"))
        except ValueError:
            raise web.HTTPBadRequest(text="backlog and after are integers") from None
        if self.clients >= self.max_clients:
            raise web.HTTPServiceUnavailable(text="too many viewers")

        sub = self.hub.subscribe()
        self.clients += 1
        response = web.StreamResponse(headers={
            "Content-Type": "text/event-stream", "Cache-Control": "no-store",
            "X-Accel-Buffering": "no"})
        try:
            await response.prepare(request)
            await response.write(b"retry: 3000\n\n")
            # The backlog is sent whole: it is not live traffic and is not rate limited.
            first = await asyncio.to_thread(self._first, backlog, after)
            for i in range(0, len(first), 1000):
                await response.write(_batch(first[i:i + 1000]))
            alerts = list(self.hub.alerts)
            if alerts:
                await response.write(_alerts(alerts))
            # Live traffic: a token bucket of max_rate per second with a burst of 20 seconds,
            # so short floods (an antenna catching up) pass and only sustained excess is cut.
            capacity = float(self.max_rate * BURST_S)
            tokens = capacity
            last = time.monotonic()
            idle = 0.0
            while True:
                await asyncio.sleep(BATCH_S)
                now = time.monotonic()
                tokens = min(capacity, tokens + (now - last) * self.max_rate)
                last = now
                lines: list[str] = []
                alert_lines: list[str] = []
                while not sub.queue.empty() and len(lines) < min(tokens, MAX_BATCH):
                    kind, line = sub.queue.get_nowait()
                    (alert_lines if kind == "alert" else lines).append(line)
                tokens -= len(lines)
                skipped = sub.dropped
                sub.dropped = 0
                if tokens < 1 and sub.queue.qsize() > self.max_rate * BURST_S:
                    while not sub.queue.empty():
                        kind, line = sub.queue.get_nowait()
                        if kind == "alert":
                            alert_lines.append(line)
                        else:
                            skipped += 1
                if lines:
                    await response.write(_batch(lines))
                    idle = 0.0
                if alert_lines:
                    await response.write(_alerts(alert_lines))
                if skipped:
                    await response.write(f"event: skipped\ndata: {skipped}\n\n".encode())
                idle += BATCH_S
                if idle >= KEEPALIVE_S:
                    await response.write(b": keepalive\n\n")
                    idle = 0.0
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            self.hub.unsubscribe(sub)
            self.clients -= 1
        return response

    async def alerts(self, request: web.Request) -> web.Response:
        body = "[" + ",".join(self.hub.alerts) + "]"
        return web.Response(text=body, content_type="application/json")

    # -- views ----------------------------------------------------------------------------

    def _need_store(self) -> Store:
        if self.store is None:
            raise web.HTTPServiceUnavailable(text="no store")
        return self.store

    async def list_views(self, request: web.Request) -> web.Response:
        return web.json_response(self._need_store().views())

    async def put_view(self, request: web.Request) -> web.Response:
        store = self._need_store()
        try:
            body = await request.json()
            query = body["q"]
            if not isinstance(query, str):
                raise TypeError
            Filters.from_query(_parse_query(query))
            store.save_view(request.match_info["name"], query)
        except (ValueError, KeyError, TypeError) as exc:
            raise web.HTTPBadRequest(text=str(exc) or "expected {\"q\": \"...\"}") from None
        return web.json_response(store.views())

    async def delete_view(self, request: web.Request) -> web.Response:
        store = self._need_store()
        if not store.delete_view(request.match_info["name"]):
            raise web.HTTPNotFound(text="no such view")
        return web.json_response(store.views())

    # -- lookups --------------------------------------------------------------------------

    async def lookup(self, request: web.Request) -> web.Response:
        if self.lookups is None:
            raise web.HTTPNotFound(text="lookups are switched off")
        if self._session is None:
            self._session = aiohttp.ClientSession()
        try:
            result = await self.lookups.internetdb(self._session, request.match_info["ip"])
        except LookupError_ as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise web.HTTPBadGateway(text=f"InternetDB did not answer: {exc}") from None
        return web.json_response(result)

    async def urlhaus(self, request: web.Request) -> web.Response:
        if self.lookups is None:
            raise web.HTTPNotFound(text="lookups are switched off")
        if self._session is None:
            self._session = aiohttp.ClientSession()
        try:
            result = await self.lookups.urlhaus(self._session, request.match_info["host"])
        except LookupError_ as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise web.HTTPBadGateway(text=f"URLhaus did not answer: {exc}") from None
        return web.json_response(result)

    @staticmethod
    def _int(request: web.Request, name: str, default: int, lo: int, hi: int) -> int:
        try:
            value = int(request.query.get(name, str(default)))
        except ValueError:
            raise web.HTTPBadRequest(text=f"{name} is a whole number") from None
        if not lo <= value <= hi:
            raise web.HTTPBadRequest(text=f"{name} is between {lo} and {hi}")
        return value

    async def campaigns(self, request: web.Request) -> web.Response:
        """Sources tied together by the distinctive patterns they share."""
        analysis = Analysis(self._need_correlator())
        shared = self._int(request, "shared", 2, 1, 8)
        memberships = analysis.campaign_input(self._window(request))
        groups = await asyncio.to_thread(Analysis.group_campaigns, memberships, shared)
        return web.json_response({"groups": analysis.describe_campaigns(groups),
                                  "min_shared": shared, "patterns_used": len(memberships)})

    async def _days(self, ips: list[str]) -> dict[str, int]:
        if self.memory is None or not ips:
            return {}
        return await asyncio.to_thread(self.memory.source_days, ips)

    async def actors(self, request: web.Request) -> web.Response:
        """Top offenders: single addresses, campaigns or organisations, by offender score."""
        corr = self._need_correlator()
        by = request.query.get("by", "ip")
        if by not in ("ip", "org", "campaign"):
            raise web.HTTPBadRequest(text="by is ip, org or campaign")
        window = self._window(request)
        limit = self._int(request, "limit", 50, 1, 200)
        try:
            filters = Filters.from_query(request.query)
        except FilterError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        actors = Actors(corr)
        kept = {s.ip for s in actors._alive(window, filters=filters)}
        # Days seen matter for single addresses; groups use their busiest members' days.
        days = await self._days(list(kept)[:20_000])
        if by == "ip":
            rows = actors.by_source(window, days, limit, filters=filters)
        elif by == "org":
            rows = actors.by_org(window, days, limit, filters=filters)
        else:
            # Campaigns are built from all sources, then kept if any member passes the filters.
            memberships = actors.campaign_input(window)
            groups = await asyncio.to_thread(Analysis.group_campaigns, memberships, 2, 60, 2000)
            if kept != {s.ip for s in actors._alive(window)}:
                groups = [g for g in groups if any(ip in kept for ip in g["members"])]
            rows = actors.by_campaign(groups, days, limit)
        return web.json_response({"by": by, "rows": rows,
                                  "filtered": bool(request.query.keys() - {"by", "w", "limit"}),
                                  "memory": self.memory is not None})

    async def actor_dossier(self, request: web.Request) -> web.Response:
        """Everything known about a set of addresses taken as one actor."""
        corr = self._need_correlator()
        raw = [x.strip() for x in request.query.get("ips", "").split(",") if x.strip()]
        ips = []
        for x in raw[:MAX_DOSSIER]:
            try:
                ips.append(str(ipaddress.ip_address(x)))
            except ValueError:
                raise web.HTTPBadRequest(text=f"not an address: {x[:60]}") from None
        if not ips:
            raise web.HTTPBadRequest(text="give ips=a,b,c")
        days = await self._days(ips)
        result = Actors(corr).dossier(ips, days, self._window(request))
        if result is None:
            raise web.HTTPNotFound(text="none of these addresses is in the console's memory")
        remembered = {}
        if self.memory is not None:
            remembered = await asyncio.to_thread(self.memory.servers, ips)
        result["servers"] = merge_servers(corr, ips, remembered)
        if self.memory is not None:
            # Day by day over the long memory, for the members that did the most.
            top = [m["ip"] for m in result["members"][:30]]
            histories = await asyncio.to_thread(
                lambda: {ip: self.memory.source_history(ip) for ip in top})
            by_day: dict[int, list[int]] = {}
            for history in histories.values():
                for d in history["days"]:
                    row = by_day.setdefault(int(d["day"]), [0, 0])
                    row[0] += d["n"]
                    row[1] += 1
            result["history"] = [[day, n, k] for day, (n, k) in sorted(by_day.items())]
            result["memory_since"] = self.memory.status()["since"]
        return web.json_response(result)

    # -- tracked actors -------------------------------------------------------------------

    def _need_tracked(self) -> Any:
        tracked = getattr(self.hub, "tracked", None)
        if tracked is None:
            raise web.HTTPNotFound(text="tracked actors are not available")
        return tracked

    def _tracked_id(self, request: web.Request) -> int:
        aid = int(request.match_info["id"])
        if aid not in self._need_tracked().actors:
            raise web.HTTPNotFound(text="no such actor")
        return aid

    async def _json_body(self, request: web.Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except (ValueError, UnicodeDecodeError):
            raise web.HTTPBadRequest(text="the body is JSON") from None
        if not isinstance(body, dict):
            raise web.HTTPBadRequest(text="the body is a JSON object")
        return body

    @staticmethod
    def _strings(body: dict[str, Any], key: str, limit: int = 20_000) -> list[str]:
        value = body.get(key) or []
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            raise web.HTTPBadRequest(text=f"{key} is a list of strings")
        return value[:limit]

    async def tracked_list(self, request: web.Request) -> web.Response:
        tracked = self._need_tracked()
        rows = tracked.list()
        corr = self.correlator
        for row in rows:
            a = tracked.actors[row["id"]]
            alive = [ip for ip in a.members if corr is not None and ip in corr.sources]
            row["alive"] = alive[:200]
        return web.json_response({"rows": rows})

    async def tracked_detail(self, request: web.Request) -> web.Response:
        tracked = self._need_tracked()
        return web.json_response(tracked.detail(self._tracked_id(request)))

    async def tracked_create(self, request: web.Request) -> web.Response:
        tracked = self._need_tracked()
        body = await self._json_body(request)
        ips = self._strings(body, "ips")
        nets = self._strings(body, "nets", 100)
        pids = self._strings(body, "patterns", 200)
        corr = self.correlator
        patterns = []
        for pid in pids:
            p = corr.patterns.get(pid) if corr is not None else None
            if p is None:
                raise web.HTTPBadRequest(text=f"unknown pattern {pid[:20]}")
            if p.kind not in TRACK_ANCHOR_KINDS:
                raise web.HTTPBadRequest(text=f"{p.kind} patterns cannot anchor an actor")
            patterns.append((pid, f"{p.kind}: {p.label}"))
        first_last = {}
        if corr is not None:
            for ip in ips:
                s = corr.sources.get(ip)
                if s is not None:
                    first_last[ip] = (s.first, s.last, s.n)
        try:
            a = tracked.create(str(body.get("name", "")), str(body.get("note", "")),
                               str(body.get("alert", "normal")), ips, nets, patterns,
                               first_last)
        except TrackedError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        return web.json_response(tracked.detail(a.id))

    async def tracked_update(self, request: web.Request) -> web.Response:
        tracked = self._need_tracked()
        aid = self._tracked_id(request)
        body = await self._json_body(request)
        try:
            if body.get("merge_into") is not None:
                into = int(body["merge_into"])
                if into not in tracked.actors:
                    raise web.HTTPBadRequest(text="no such actor to merge into")
                a = tracked.merge(aid, into)
            else:
                remove = body.get("remove_anchors") or []
                if not isinstance(remove, list) or not all(
                        isinstance(x, list) and len(x) == 2 for x in remove):
                    raise web.HTTPBadRequest(text="remove_anchors is a list of [kind, value]")
                a = tracked.update(
                    aid,
                    name=body.get("name") if isinstance(body.get("name"), str) else None,
                    note=body.get("note") if isinstance(body.get("note"), str) else None,
                    alert=body.get("alert") if isinstance(body.get("alert"), str) else None,
                    add_ips=self._strings(body, "add_ips"),
                    remove_ips=self._strings(body, "remove_ips"),
                    add_nets=self._strings(body, "add_nets", 100),
                    remove_anchors=[(str(k), str(v)) for k, v in remove])
        except (TrackedError, ValueError, TypeError) as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        return web.json_response(tracked.detail(a.id))

    async def tracked_delete(self, request: web.Request) -> web.Response:
        tracked = self._need_tracked()
        tracked.delete(self._tracked_id(request))
        return web.json_response({"deleted": True})

    async def port_matrix(self, request: web.Request) -> web.Response:
        analysis = Analysis(self._need_correlator())
        top = self._int(request, "top", 30, 5, 60)
        sets = analysis.port_sets(self._window(request))
        return web.json_response(await asyncio.to_thread(Analysis.port_matrix, sets, top))

    async def undeclared(self, request: web.Request) -> web.Response:
        analysis = Analysis(self._need_correlator())
        return web.json_response(analysis.undeclared_scanners(
            self._window(request), min_ports=self._int(request, "min_ports", 40, 5, 1000)))

    async def rhythm(self, request: web.Request) -> web.Response:
        """Records and sources by weekday and hour, for everything, a country or an AS."""
        if self.memory is None:
            raise web.HTTPNotFound(text="long memory is switched off")
        key = request.query.get("key", "*")
        if not (key == "*" or re.fullmatch(r"cc:[A-Z]{2}|as:\d{1,10}", key)):
            raise web.HTTPBadRequest(text="key is *, cc:XX or as:NUMBER")
        days = self._int(request, "days", 28, 1, 400)
        return web.json_response(await asyncio.to_thread(self.memory.rhythm, key, days))

    async def exploit_timeline(self, request: web.Request) -> web.Response:
        """For each known exploit seen here: when CISA listed its CVEs, and when it first
        reached the antennas."""
        corr = self._need_correlator()
        rows = []
        for sig in SIGNATURES:
            pid = pattern_id("exploit", sig.id)
            p = corr.patterns.get(pid)
            first = self.memory.first_seen.get(pid) if self.memory is not None else None
            if first is None and p is None:
                continue
            first = min(x for x in (first, p.first if p else None) if x is not None)
            cves = []
            for cve in sig.cves:
                entry = self.kev.get(cve) if self.kev is not None else None
                added = None
                if entry and entry.get("added"):
                    try:
                        added = calendar.timegm(time.strptime(entry["added"], "%Y-%m-%d"))
                    except ValueError:
                        added = None
                cves.append({"id": cve, "kev_added": entry.get("added") if entry else None,
                             "epss": self.epss.get(cve) if self.epss is not None else None,
                             "days_after_kev": round((first - added) / 86400) if added else None})
            rows.append({"id": sig.id, "name": sig.name, "kind": sig.kind, "first_here": first,
                         "sources": len(p.members) if p else 0, "cves": cves})
        rows.sort(key=lambda r: -r["first_here"])
        since = (self.memory.started_day or 0) * 86400 if self.memory is not None else None
        return web.json_response({"exploits": rows, "memory_since": since})

    async def curiosities(self, request: web.Request) -> web.Response:
        """Patterns first seen in the window that only one to three sources share."""
        corr = self._need_correlator()
        mem = self.memory
        rows = corr.curiosities(
            self._window(request) or 86400,
            mem.first_seen.get if mem is not None else (lambda _pid: None),
            (mem.started_day or 0) * 86400 if mem is not None and mem.started_day else None)
        return web.json_response(rows)

    async def passwords(self, request: web.Request) -> web.Response:
        """The shape of the passwords tried, those made for our antennas, and how often the
        most tried ones appear in breaches."""
        corr = self._need_correlator()
        pairs = corr.credential_pairs(self._window(request))
        result = analyse_passwords(pairs, self.hub.cred_tokens)
        checked = {}
        if self.pwned is not None and self.pwned.enabled and result["top"]:
            if self._session is None:
                self._session = aiohttp.ClientSession()
            checked = await self.pwned.counts(self._session, [p for p, _, _ in result["top"][:40]])
        result["top"] = [[p, s, n, checked.get(p)] for p, s, n in result["top"]]
        result["pwned"] = {"enabled": bool(self.pwned and self.pwned.enabled),
                           "error": self.pwned.error if self.pwned else None,
                           "source": "Have I Been Pwned, Pwned Passwords"}
        return web.json_response(result)

    async def trends(self, request: web.Request) -> web.Response:
        """Sources per tag per day over the last week, with the tags that stand out today."""
        if self.memory is None:
            raise web.HTTPNotFound(text="long memory is switched off")
        days = self._int(request, "days", 8, 4, 60)
        rows = await asyncio.to_thread(self.memory.trends, None, days)
        return web.json_response({"tags": [{**describe(r["tag"]), **r} for r in rows[:200]],
                                  "days": days})

    async def tag_info(self, request: web.Request) -> web.Response:
        """Names and explanations for tags, and what each verdict means."""
        tags = [t for t in request.query.get("t", "").split(",") if t][:300]
        return web.json_response({"tags": {t: describe(t) for t in tags},
                                  "verdicts": VERDICTS})

    async def mirror(self, request: web.Request) -> web.Response:
        """How the Internet's search engines and blocklists see each antenna."""
        now = time.time()
        if (self.mirror_cache is not None and now - self.mirror_cache[0] < 6 * 3600
                and request.query.get("refresh") != "1"):
            return web.json_response({**self.mirror_cache[1], "cached": True})
        out = []
        for src in (self.sources() if self.sources is not None else []):
            ip = await resolve(src["url"])
            row: dict[str, Any] = {"name": src["name"], "ip": ip}
            status = src.get("status") or {}
            seen = None
            if ip and self.lookups is not None and self.lookups.cfg.internetdb:
                if self._session is None:
                    self._session = aiohttp.ClientSession()
                try:
                    seen = await self.lookups.internetdb(self._session, ip)
                except (LookupError_, aiohttp.ClientError, TimeoutError, ValueError) as exc:
                    row["lookup_error"] = str(exc) or exc.__class__.__name__
            row["internetdb"] = seen
            row.update(compare(status.get("services"), status.get("feed_port"), seen))
            if not status.get("services"):
                row["notes"].insert(0, "This antenna does not say what it exposes (an older "
                                       "version): only the search engine's side is shown.")
            if ip:
                hits, score = self.hub.ioc.lookup(ip)
                row["listed"] = hits
                row["score"] = score
                if hits:
                    row["notes"].append(
                        f"The antenna itself is in {', '.join(hits)}: decoys answer, and "
                        "some lists name every address that answers on many ports.")
            out.append(row)
        result = {"antennas": out, "at": now}
        self.mirror_cache = (now, result)
        return web.json_response({**result, "cached": False})

    async def timeline(self, request: web.Request) -> web.Response:
        """Long-term time series of records and sources per category, verdict, level, country
        and ASN, from the compact daily (and medium-term hourly) rollup."""
        if self.memory is None or not self.memory.cfg.enabled:
            raise web.HTTPNotFound(text="trends need the long memory (memory.enabled)")
        now = time.time()
        gran = request.query.get("granularity", "day")
        gran = gran if gran in ("day", "hour") else "day"
        try:
            span = (7 * 86400) if gran == "hour" else (90 * 86400)
            to_t = float(request.query.get("to", now))
            from_t = float(request.query.get("from", to_t - span))
        except ValueError as exc:
            raise web.HTTPBadRequest(text="from and to must be epoch seconds") from exc
        # Cap the window so a huge range cannot ask for an unbounded series.
        max_span = (60 * 86400) if gran == "hour" else (self.memory.cfg.trend_days * 86400)
        from_t = max(from_t, to_t - max_span)
        data = await asyncio.to_thread(self.memory.trend_series, from_t, to_t, gran)
        return web.json_response(data)

    async def tarpit(self, request: web.Request) -> web.Response:
        """Who knocked on the tarpits, who came in, how long they stayed, why they left."""
        if self.store is None or not self.store.cfg.enabled:
            raise web.HTTPNotFound(text="the tarpit view needs the history (history.enabled)")
        window = self._window(request) or self.store.cfg.hours * 3600
        since = time.time() - window
        rows, knocked = await asyncio.to_thread(self.store.tarpit, since)
        counters = self.antennas() if self.antennas is not None else {}
        return web.json_response(analyse_tarpit(rows, knocked, window, counters))

    async def ripestat(self, request: web.Request) -> web.Response:
        if self.lookups is None:
            raise web.HTTPNotFound(text="lookups are switched off")
        if self._session is None:
            self._session = aiohttp.ClientSession()
        try:
            result = await self.lookups.ripestat(self._session, request.match_info["ip"])
        except LookupError_ as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise web.HTTPBadGateway(text=f"RIPEstat did not answer: {exc}") from None
        return web.json_response(result)

    async def knowledge(self, request: web.Request) -> web.Response:
        """Explanations for the page: research scanners, record kinds, lists, badges."""
        research = self.hub.research
        info = research.info if research is not None else {}
        return web.json_response({"scanners": scanner_cards(info), **glossary()},
                                 headers={"Cache-Control": "no-store"})

    # -- correlation ----------------------------------------------------------------------

    def _need_correlator(self) -> Correlator:
        if self.correlator is None or not self.correlator.enabled:
            raise web.HTTPNotFound(text="correlation is switched off")
        return self.correlator

    @staticmethod
    def _window(request: web.Request) -> float:
        try:
            return max(0.0, float(request.query.get("w", "86400")))
        except ValueError:
            raise web.HTTPBadRequest(text="w is a number of seconds") from None

    async def source(self, request: web.Request) -> web.Response:
        ip = request.match_info["ip"]
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise web.HTTPBadRequest(text="not an address") from None
        profile = self.correlator.profile(ip) if self.correlator is not None else None
        records: list[str] = []
        if self.store is not None and self.store.cfg.enabled:
            await asyncio.to_thread(self.store.flush)
            records = await asyncio.to_thread(self.store.records_of, ip, SOURCE_RECORDS)
        else:
            records = [ln for ln in self.hub.buffer if f'"ip":"{ip}"' in ln][-SOURCE_RECORDS:]
        history = None
        if self.memory is not None:
            history = await asyncio.to_thread(self.memory.source_history, ip)
            if not history["days"]:
                history = None
        if profile is None and not records and history is None:
            raise web.HTTPNotFound(text="this source is not in the history")
        extra = {"history": history, "note": self._note(f"ip:{ip}"),
                 "campaign": await self._campaign(ip)}
        fallback = getattr(self.hub.geo, "fallback", None)
        if profile is not None and fallback is not None:
            profile["asn_country"] = fallback.country(ip)
        body = ('{"profile":' + json.dumps(profile, separators=(",", ":"))
                + ',"records":[' + ",".join(records) + "],"
                + json.dumps(extra, separators=(",", ":"))[1:])
        return web.Response(text=body, content_type="application/json")

    async def _campaign(self, ip: str) -> dict[str, Any] | None:
        """The campaign a source's dropper belongs to: everyone who sent the same command, and
        the servers it pointed to over time."""
        corr = self.correlator
        src = corr.sources.get(ip) if corr is not None else None
        if src is None:
            return None
        found = [p for pid in src.patterns if (p := corr.patterns.get(pid)) is not None
                 and p.kind == "dropper"]
        if not found:
            return None
        p = max(found, key=lambda p: (src.pattern_hits.get(p.id, 0), p.n))
        ips, remembered = set(p.members), {}
        if self.memory is not None:
            cached = self._campaigns.get(p.id)
            if cached is None or time.monotonic() - cached[0] > 300:
                got = await asyncio.to_thread(self.memory.campaign, p.id)
                if len(self._campaigns) > 200:
                    self._campaigns.clear()
                cached = self._campaigns[p.id] = (time.monotonic(), got)
            ips |= set(cached[1][0])
            remembered = cached[1][1]
        return {"pattern": p.id, "label": p.label, "sources": len(ips),
                "servers": merge_servers(corr, list(ips), remembered)[-50:]}

    async def list_patterns(self, request: web.Request) -> web.Response:
        corr = self._need_correlator()
        kind = request.query.get("kind", "tcp")
        if kind not in KINDS:
            raise web.HTTPBadRequest(text=f"kind is one of {', '.join(KINDS)}")
        try:
            min_sources = max(1, int(request.query.get("min", "2")))
        except ValueError:
            raise web.HTTPBadRequest(text="min is an integer") from None
        # On the event loop: the correlation is fed there and must not change underneath.
        rows = corr.list_patterns(kind, self._window(request), min_sources)
        now = time.time()
        labels = self.store.labels() if self.store is not None else {}
        for row in rows:
            if self.memory is not None:
                row["first_seen"] = self.memory.first_seen.get(row["id"])
                row["new"] = self.memory.is_new(row["id"], now, self.memory.cfg.new_hours)
            row["label_tag"] = labels.get(f"pattern:{row['id']}", "")
        if request.query.get("sort") == "new":
            rows.sort(key=lambda r: -(r.get("first_seen") or 0))
        return web.json_response(rows)

    async def pattern(self, request: web.Request) -> web.Response:
        corr = self._need_correlator()
        pid = request.match_info["id"]
        found = corr.pattern(pid, self._window(request))
        history = None
        if self.memory is not None:
            history = await asyncio.to_thread(self.memory.pattern_history, pid)
        if found is None:
            if not history or not history["days"]:
                raise web.HTTPNotFound(text="no such pattern in this window")
            found = {"id": pid, "members": [], "sources": 0, "records": 0, "label": "",
                     "countries": [], "networks": []}
        found["history"] = history
        found["note"] = self._note(f"pattern:{pid}")
        if self.memory is not None and found["members"]:
            days = await asyncio.to_thread(self.memory.source_days,
                                           [m["ip"] for m in found["members"]])
            for m in found["members"]:
                m["days"] = days.get(m["ip"], 0)
        return web.json_response(found)

    # -- comparing, networks, timing -------------------------------------------------------

    def _investigations(self) -> Investigations:
        return Investigations(self._need_correlator())

    # -- watched addresses ----------------------------------------------------------------

    def _need_watch(self) -> Any:
        if self.watchlist is None:
            raise web.HTTPNotFound(text="no watchlist")
        return self.watchlist

    async def watch_list(self, request: web.Request) -> web.Response:
        return web.json_response({"entries": self._need_watch().listing()})

    async def watch_add(self, request: web.Request) -> web.Response:
        wl = self._need_watch()
        try:
            body = await request.json()
            if not isinstance(body, dict) or not isinstance(body.get("address"), str):
                raise TypeError
            entry = wl.add(body["address"], str(body.get("note") or ""))
        except (ValueError, TypeError) as exc:
            raise web.HTTPBadRequest(text=str(exc) or "expected {\"address\": \"...\"}") from None
        if self.store is not None:
            self.store.save_watch(entry.address, entry.note, entry.added)
        # What the history already holds from it, so the answer is not "nothing" for a source
        # that came an hour ago.
        history = 0
        if self.store is not None and self.store.cfg.enabled:
            self.store.flush()
            counts = await asyncio.to_thread(self.store.counts_by_ip,
                                             time.time() - self.store.cfg.hours * 3600)
            history = sum(n for ip, n in counts.items() if wl.match(ip) is entry)
        return web.json_response({"entries": wl.listing(), "added": entry.address,
                                  "history": history})

    async def watch_remove(self, request: web.Request) -> web.Response:
        wl = self._need_watch()
        address = request.query.get("address", "")
        try:
            removed = wl.remove(address)
        except ValueError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        if not removed:
            raise web.HTTPNotFound(text="not watched from the page")
        if self.store is not None:
            self.store.delete_watch(watch_normalise(address))
        return web.json_response({"entries": wl.listing()})

    # -- practice -------------------------------------------------------------------------

    def _need_practice(self) -> Any:
        if self.practice is None or self.practice.db is None:
            raise web.HTTPNotFound(text="practice is switched off")
        return self.practice

    @staticmethod
    def _case_id(request: web.Request) -> int:
        try:
            return int(request.match_info["id"])
        except ValueError:
            raise web.HTTPBadRequest(text="bad case id") from None

    async def practice_summary(self, request: web.Request) -> web.Response:
        p = self._need_practice()
        return web.json_response(await asyncio.to_thread(p.summary))

    async def practice_case(self, request: web.Request) -> web.Response:
        found = self._need_practice().case(self._case_id(request))
        if found is None:
            raise web.HTTPNotFound(text="no such case")
        return web.json_response(found)

    async def practice_answer(self, request: web.Request) -> web.Response:
        p = self._need_practice()
        try:
            body = await request.json()
            answers = body.get("answers") or {}
            if not isinstance(answers, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in answers.items()):
                raise TypeError
            found = p.answer(self._case_id(request), answers, body.get("predict"))
        except (ValueError, TypeError, AttributeError) as exc:
            raise web.HTTPBadRequest(text=str(exc) or "expected {\"answers\": {...}}") from None
        if found is None:
            raise web.HTTPNotFound(text="no such case")
        return web.json_response(found)

    async def practice_skip(self, request: web.Request) -> web.Response:
        if not self._need_practice().skip(self._case_id(request)):
            raise web.HTTPNotFound(text="no open case with that id")
        return web.json_response({"ok": True})

    async def practice_mission(self, request: web.Request) -> web.Response:
        p = self._need_practice()
        try:
            body = await request.json()
            ip = body.get("ip") if isinstance(body, dict) else None
            if not isinstance(ip, str) or len(ip) > 64:
                raise TypeError
            return web.json_response(p.submit_mission(request.match_info["id"], ip))
        except KeyError:
            raise web.HTTPNotFound(text="no such mission today") from None
        except (ValueError, TypeError) as exc:
            raise web.HTTPBadRequest(text=str(exc) or "expected {\"ip\": \"...\"}") from None

    async def similar(self, request: web.Request) -> web.Response:
        found = self._investigations().similar(request.match_info["ip"])
        if found is None:
            raise web.HTTPNotFound(text="not in the last hours")
        return web.json_response(found)

    async def infrastructure(self, request: web.Request) -> web.Response:
        found = self._investigations().infrastructure(request.match_info["ip"])
        if found is None:
            raise web.HTTPNotFound(text="not in the last hours")
        return web.json_response(found)

    async def compare_sources(self, request: web.Request) -> web.Response:
        a, b = request.query.get("a", ""), request.query.get("b", "")
        result = self._investigations().compare_sources(a, b)
        if result is None:
            raise web.HTTPNotFound(text="both sources must be in the last hours")
        if self.memory is not None:
            ha = await asyncio.to_thread(self.memory.source_history, a)
            hb = await asyncio.to_thread(self.memory.source_history, b)
            days_a = {d["day"] for d in ha["days"]}
            days_b = {d["day"] for d in hb["days"]}
            result["same"]["days"] = sorted(days_a & days_b)
            result["days"] = {"a": sorted(days_a), "b": sorted(days_b), "since": ha["since"]}
        return web.json_response(result)

    async def compare_patterns(self, request: web.Request) -> web.Response:
        result = self._investigations().compare_patterns(
            request.query.get("a", ""), request.query.get("b", ""), self._window(request))
        if result is None:
            raise web.HTTPNotFound(text="both patterns must be in the window")
        return web.json_response(result)

    async def network(self, request: web.Request) -> web.Response:
        asn_text, net = request.query.get("asn"), request.query.get("net")
        asn = None
        if asn_text is not None:
            asn_text = asn_text.lower().removeprefix("as")
            if not asn_text.isdigit():
                raise web.HTTPBadRequest(text="asn is a number")
            asn = int(asn_text)
        elif net is None:
            raise web.HTTPBadRequest(text="give asn= or net=")
        result = self._investigations().network(asn=asn, net=net)
        if result is None:
            raise web.HTTPBadRequest(text="not a network")
        if self.memory is not None:
            prefix = None
            if net is not None:
                try:
                    n = ipaddress.ip_network(net, strict=False)
                    if n.version == 4 and n.prefixlen == 24:
                        prefix = str(n.network_address).rsplit(".", 1)[0]
                except ValueError:
                    pass
            if asn is not None or prefix is not None:
                result["days"] = await asyncio.to_thread(self.memory.network_history, asn,
                                                         prefix)
                result["since"] = self.memory.status()["since"]
        return web.json_response(result)

    async def timing(self, request: web.Request) -> web.Response:
        result = self._investigations().timing(request.match_info["id"], self._window(request))
        if result is None:
            raise web.HTTPNotFound(text="no such pattern in this window")
        return web.json_response(result)

    async def rdns(self, request: web.Request) -> web.Response:
        if self.lookups is None:
            raise web.HTTPNotFound(text="lookups are switched off")
        try:
            return web.json_response(await self.lookups.rdns(request.match_info["ip"]))
        except LookupError_ as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None

    async def credentials(self, request: web.Request) -> web.Response:
        """Usernames and passwords tried against the antennas in the window."""
        corr = self._need_correlator()
        return web.json_response(corr.credentials(self._window(request)))

    async def changes(self, request: web.Request) -> web.Response:
        """What changed on a day against the day before (``ago=1`` is yesterday)."""
        if self.memory is None:
            raise web.HTTPNotFound(text="long memory is switched off")
        try:
            ago = int(request.query.get("ago", "1"))
        except ValueError:
            raise web.HTTPBadRequest(text="ago is a number of days") from None
        if not 0 <= ago <= 400:
            raise web.HTTPBadRequest(text="ago is between 0 and 400")
        day = int(time.time() // 86400) - ago
        return web.json_response(await asyncio.to_thread(self.memory.changes, day))

    def _need_sql(self) -> SqlConsole:
        if self.sql is None:
            raise web.HTTPNotFound(text="the SQL console is switched off (web.sql)")
        return self.sql

    async def sql_schema(self, request: web.Request) -> web.Response:
        sql = self._need_sql()
        try:
            return web.json_response(await asyncio.to_thread(sql.schema))
        except Exception as exc:  # noqa: BLE001 - a damaged or missing file is reported
            raise web.HTTPServiceUnavailable(text=str(exc)) from None

    async def sql_query(self, request: web.Request) -> web.Response:
        """One read-only query over the history and the long memory."""
        sql = self._need_sql()
        try:
            body = await request.json()
            query = body.get("query")
            if not isinstance(query, str):
                raise TypeError
        except (ValueError, TypeError, AttributeError):
            raise web.HTTPBadRequest(text='expected {"query": "SELECT ..."}') from None
        if self.sql_running.locked():
            raise web.HTTPTooManyRequests(text="two queries are already running")
        async with self.sql_running:
            if self.store is not None:
                await asyncio.to_thread(self.store.flush)
            try:
                result = await asyncio.to_thread(sql.run, query)
            except QueryError as exc:
                return web.json_response({"error": str(exc)}, status=400)
        return web.json_response(result)

    async def exploits(self, request: web.Request) -> web.Response:
        """The known-exploit list, with what the CISA catalogue says about each CVE."""
        out = []
        for sig in SIGNATURES:
            cves = []
            for cve in sig.cves:
                entry = self.kev.get(cve) if self.kev is not None else None
                score = self.epss.get(cve) if self.epss is not None else None
                cves.append({"id": cve, "kev": entry is not None, "epss": score,
                             "kev_name": entry["name"] if entry else None,
                             "kev_added": entry["added"] if entry else None,
                             "ransomware": entry["ransomware"] if entry else None})
            out.append({"id": sig.id, "name": sig.name, "kind": sig.kind, "cves": cves})
        return web.json_response(out)

    # -- notes and labels -----------------------------------------------------------------

    async def list_notes(self, request: web.Request) -> web.Response:
        return web.json_response(self._need_store().notes())

    async def put_note(self, request: web.Request) -> web.Response:
        store = self._need_store()
        target = request.match_info["target"]
        try:
            body = await request.json()
            label, note = body.get("label", ""), body.get("note", "")
            if not isinstance(label, str) or not isinstance(note, str):
                raise TypeError("label and note are text")
            check_note(target, label.strip(), note)
            store.save_note(target, label, note)
        except (ValueError, TypeError, AttributeError) as exc:
            raise web.HTTPBadRequest(text=str(exc) or "expected {\"label\", \"note\"}") from None
        return web.json_response(store.notes().get(target, {}))

    def _note(self, target: str) -> dict | None:
        if self.store is None:
            return None
        return self.store.notes().get(target)

    # -- exports --------------------------------------------------------------------------

    def _filters(self, request: web.Request) -> Filters:
        query: dict[str, str] = dict(request.query)
        name = query.pop("view", None)
        query.pop("token", None)
        if name is not None:
            stored = self._need_store().view(name)
            if stored is None:
                raise web.HTTPNotFound(text="no such view")
            query = {**_parse_query(stored), **query}
        try:
            f = Filters.from_query(query)
        except FilterError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        if f.label is not None and self.store is not None:
            f.labels = {t[3:]: lab for t, lab in self.store.labels().items()
                        if t.startswith("ip:")}
        return f

    def _batches(self, f: Filters):
        if self.store is not None and self.store.cfg.enabled:
            self.store.flush()
            since = time.time() - f.window if f.window else 0.0
            return self.store.since(since)
        return [list(self.hub.buffer)]

    async def export_events(self, request: web.Request) -> web.StreamResponse:
        """Every matching record in the history, streamed: no limit on how many, and the
        console never holds them all in memory. Compressed on the way when the browser
        accepts it."""
        f = self._filters(request)
        fmt = request.match_info["fmt"]
        stamp = time.strftime("%Y%m%d-%H%M%S")
        kinds = {"json": "application/json", "jsonl": "application/x-ndjson",
                 "csv": "text/csv"}
        resp = web.StreamResponse(headers={
            "Content-Type": f"{kinds[fmt]}; charset=utf-8",
            "Content-Disposition": f'attachment; filename="flensburg-{stamp}.{fmt}"',
            "Cache-Control": "no-store"})
        resp.enable_compression()
        await resp.prepare(request)
        records = f.stream(lambda: self._batches(f), now=time.time())
        done = object()

        def chunk() -> str | object:
            part = list(itertools.islice(records, EXPORT_CHUNK))
            if not part:
                return done
            if fmt == "csv":
                out = io.StringIO()
                csv.writer(out).writerows([_cell(v) for v in _csv_row(e)] for e in part)
                return out.getvalue()
            lines = [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in part]
            return "".join(line + "\n" for line in lines) if fmt == "jsonl" else ",".join(lines)

        if fmt == "csv":
            head = io.StringIO()
            csv.writer(head).writerow(CSV_COLUMNS)
            await resp.write(head.getvalue().encode())
        elif fmt == "json":
            await resp.write(b"[")
        first = True
        while True:
            text = await asyncio.to_thread(chunk)
            if text is done:
                break
            assert isinstance(text, str)
            if fmt == "json" and not first:
                text = "," + text
            first = False
            await resp.write(text.encode())
        if fmt == "json":
            await resp.write(b"]")
        await resp.write_eof()
        return resp

    async def export_ips(self, request: web.Request) -> web.Response:
        try:
            min_events = int(request.query.get("min", "1"))
        except ValueError:
            raise web.HTTPBadRequest(text="min is an integer") from None
        pid = request.query.get("pattern")
        if pid is not None:
            # Every member of a pattern, over the window (24 hours unless w says otherwise).
            found = self._need_correlator().pattern(pid, self._window(request), limit=100_000)
            if found is None:
                raise web.HTTPNotFound(text="no such pattern in this window")
            sources = {m["ip"]: {"n": m["n"]} for m in found["members"]}
        else:
            f = self._filters(request)
            sources = await asyncio.to_thread(lambda: f.sources(self._batches(f)))
        ips = sorted((ip for ip, s in sources.items() if s["n"] >= min_events),
                     key=lambda ip: (-sources[ip]["n"], ip))
        head = (f"# flensburg console address list, {len(ips)} sources, "
                f"{time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")
        return web.Response(text=head + "".join(ip + "\n" for ip in ips),
                            content_type="text/plain", headers={"Cache-Control": "no-store"})


CSV_COLUMNS = ["time", "antenna", "seq", "kind", "src_ip", "src_port", "dst_port", "proto",
               "country", "asn", "network", "ioc_lists", "ioc_score", "research", "detail"]


def _csv_row(e: dict) -> list:
    g = e.get("g") or {}
    t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(e.get("t", 0))))
    return [t, e.get("a"), e.get("seq"), e.get("k"), e.get("ip"), e.get("sp", ""),
            e.get("dp", ""), e.get("p"), g.get("cc", ""), g.get("asn", ""), g.get("org", ""),
            " ".join(e.get("i") or ()), e.get("sc", ""), e.get("rs", ""), e.get("x", "")]


def _cell(value: Any) -> Any:
    # Spreadsheets run cells that start with these as formulas; the data is attacker-made.
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@functools.cache
def _asset_hash(name: str) -> str:
    return hashlib.sha256((STATIC / name).read_bytes()).hexdigest()[:12]


def _parse_query(text: str) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(text.lstrip("#?"), keep_blank_values=False))


def _batch(lines: list[str]) -> bytes:
    last = json.loads(lines[-1])["id"]
    return f"id: {last}\nevent: batch\ndata: [{','.join(lines)}]\n\n".encode()


def _alerts(lines: list[str]) -> bytes:
    return f"event: alert\ndata: [{','.join(lines)}]\n\n".encode()
