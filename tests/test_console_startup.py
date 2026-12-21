"""The console answers health checks while it reads its history back."""

import asyncio
import json
import os
import signal
import socket
import threading

import aiohttp
from test_console_v2 import cfg

from flensburg.console import app as app_module


def test_port_opens_before_the_history_is_read(tmp_path, monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    console = app_module.Console(cfg(tmp_path, web={"host": "127.0.0.1", "port": port}))
    done = threading.Event()
    restore = console.hub.restore
    monkeypatch.setattr(console.hub, "restore", lambda: (done.wait(10), restore()))
    console.hub.restoring = (30, 60)
    for name in ("_geo_loop", "_ioc_loop", "_antennas", "_tokens_loop"):
        async def idle(*a, **k):
            await asyncio.sleep(3600)
        monkeypatch.setattr(console, name, idle)

    async def get(client, path):
        async with client.get(f"http://127.0.0.1:{port}{path}") as r:
            return r.status, await r.text()

    async def scenario():
        running = asyncio.create_task(console.run())
        async with aiohttp.ClientSession() as client:
            for _ in range(100):
                try:
                    assert (await get(client, "/healthz"))[0] == 200
                    break
                except aiohttp.ClientConnectorError:
                    await asyncio.sleep(0.05)
            status, page = await get(client, "/")
            assert status == 503 and "Reading the history" in page
            assert (await get(client, "/api/status"))[0] == 503
            assert (await get(client, "/static/app.css"))[0] == 200
            assert "/static/loading.js" in page
            assert (await get(client, "/static/loading.js"))[0] == 200
            health = json.loads((await get(client, "/healthz"))[1])
            assert health == {"ok": True, "loading": True, "progress": 50}
            done.set()
            for _ in range(100):
                if (await get(client, "/"))[0] == 200:
                    break
                await asyncio.sleep(0.05)
            assert (await get(client, "/api/status"))[0] == 200
            assert json.loads((await get(client, "/healthz"))[1]) == {"ok": True}
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(running, 10)

    asyncio.run(scenario())
