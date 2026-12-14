import asyncio
import json
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import make_web, rec

from flensburg.console.config import MemoryConfig
from flensburg.console.memory import LongMemory
from flensburg.console.sql import QueryError, SqlConsole


@pytest.fixture
def console(tmp_path):
    hub, web = make_web(tmp_path)
    for n in range(5):
        hub.publish("vps", rec(n + 1, ip=f"192.0.2.{n % 2 + 1}", port=23 if n < 3 else 80))
    hub.store.flush()
    mem = LongMemory(MemoryConfig(), tmp_path)
    for line in hub.buffer:
        mem.observe(json.loads(line), [])
    mem.flush()
    return hub, web, SqlConsole(hub.store.path, mem.path)


def test_read_only_queries(console):
    _, _, sql = console
    out = sql.run("SELECT port, count(DISTINCT ip) AS sources FROM ev GROUP BY port ORDER BY port")
    assert out["columns"] == ["port", "sources"] and out["rows"] == [[23, 2], [80, 2]]
    assert sql.run("SELECT count(*) FROM memory.source_days;")["rows"] == [[2]]
    assert sql.run("SELECT 1 FROM ev", max_rows=2)["more"] is True
    for bad in ("DELETE FROM events", "DROP TABLE events", "UPDATE notes SET label = 'x'",
                "ATTACH DATABASE '/tmp/x.db' AS x", "PRAGMA journal_mode = DELETE",
                "CREATE TABLE x (a)", "SELECT 1; DELETE FROM events",
                "SELECT load_extension('x')", "", "SELECT * FROM nowhere"):
        with pytest.raises(QueryError):
            sql.run(bad)
    assert sql.run("SELECT count(*) FROM events")["rows"] == [[5]]
    tables = {t["name"] for t in sql.schema()["tables"]}
    assert {"events", "ev", "notes", "memory.source_days"} <= tables


def test_time_limit(console, monkeypatch):
    _, _, sql = console
    monkeypatch.setattr("flensburg.console.sql.TIME_LIMIT_S", 0.05)
    started = time.monotonic()
    with pytest.raises(QueryError, match="stopped"):
        sql.run("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                "SELECT count(*) FROM c")
    assert time.monotonic() - started < 2


def test_sql_endpoints(console):
    _, web, sql = console
    web.sql = sql

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            hdr = {"X-Requested-With": "flensburg"}
            ok = await (await client.post("/api/sql", json={"query": "SELECT count(*) FROM ev"},
                                          headers=hdr)).json()
            bad = await client.post("/api/sql", json={"query": "DELETE FROM events"},
                                    headers=hdr)
            no_header = (await client.post("/api/sql", json={"query": "SELECT 1"})).status
            schema = await (await client.get("/api/sql/schema")).json()
            return ok, bad.status, (await bad.json())["error"], no_header, schema

    ok, status, error, no_header, schema = asyncio.run(main())
    assert ok["rows"] == [[5]] and status == 400 and "not authorized" in error
    assert no_header == 403 and schema["examples"]


def test_examples_run(console):
    _, _, sql = console
    for example in sql.schema()["examples"]:
        sql.run(example["query"])
