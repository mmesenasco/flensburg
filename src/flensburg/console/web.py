"""The console web application: one page, a status API and a live stream for browsers."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from importlib import resources
from pathlib import Path
from typing import Any

from aiohttp import web

from .. import __version__
from .hub import Hub

BATCH_S = 0.25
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
                 users: dict[str, str] | None = None, status: Any = None) -> None:
        self.hub = hub
        self.title = title
        self.max_clients = max_clients
        self.max_rate = max_rate
        self.users = users
        self.status_fn = status or (lambda: {})
        self.clients = 0
        self._verified: dict[str, float] = {}

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._security])
        app.router.add_get("/", self.index)
        app.router.add_get("/healthz", self.healthz)
        app.router.add_get("/api/status", self.status)
        app.router.add_get("/api/stream", self.stream)
        app.router.add_static("/static/", STATIC, show_index=False)
        return app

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
        if request.path != "/healthz" and not self._authorized(request):
            raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Basic realm="console"'})
        response = await handler(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    async def index(self, request: web.Request) -> web.Response:
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        page = page.replace("{{title}}", html.escape(self.title)).replace("{{version}}",
                                                                           __version__)
        return web.Response(text=page, content_type="text/html",
                            headers={"Cache-Control": "no-store"})

    async def healthz(self, request: web.Request) -> web.Response:
        return web.json_response({"ok": True})

    async def status(self, request: web.Request) -> web.Response:
        body = dict(self.status_fn())
        body.update({"version": __version__, "title": self.title, "clients": self.clients,
                     "total": self.hub.total, "buffered": len(self.hub.buffer),
                     "max_rate": self.max_rate})
        return web.json_response(body)

    async def stream(self, request: web.Request) -> web.StreamResponse:
        try:
            backlog = min(int(request.query.get("backlog", "2000")), len(self.hub.buffer))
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
            first = self.hub.backlog(backlog)
            if after:
                first = [ln for ln in first if json.loads(ln)["id"] > after]
            for i in range(0, len(first), 1000):
                await response.write(_batch(first[i:i + 1000]))
            per_batch = max(1, int(self.max_rate * BATCH_S))
            idle = 0.0
            while True:
                await asyncio.sleep(BATCH_S)
                lines = []
                while not sub.queue.empty() and len(lines) < per_batch:
                    lines.append(sub.queue.get_nowait())
                skipped = 0
                while not sub.queue.empty() and sub.queue.qsize() > per_batch * 8:
                    sub.queue.get_nowait()
                    skipped += 1
                skipped += sub.dropped
                sub.dropped = 0
                if lines:
                    await response.write(_batch(lines))
                    idle = 0.0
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


def _batch(lines: list[str]) -> bytes:
    last = json.loads(lines[-1])["id"]
    return f"id: {last}\nevent: batch\ndata: [{','.join(lines)}]\n\n".encode()
