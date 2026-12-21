"""Read-only SQL over the console's history and long memory.

Queries run on a separate connection opened read-only, with an authorizer that allows nothing
but reading, a time limit and a row limit, so a query can neither change nor block the console.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any

MAX_QUERY = 10_000
MAX_ROWS = 1000
MAX_CELL = 2000
TIME_LIMIT_S = 5.0

# Records with their fields taken out of the JSON line, so they read like a table.
EV_VIEW = """
CREATE TEMP VIEW ev AS SELECT
  id, ts, datetime(ts, 'unixepoch') AS time, ip,
  json_extract(line, '$.a') AS antenna, json_extract(line, '$.k') AS kind,
  json_extract(line, '$.p') AS proto, json_extract(line, '$.dp') AS port,
  json_extract(line, '$.g.cc') AS cc, json_extract(line, '$.g.asn') AS asn,
  json_extract(line, '$.g.org') AS org, json_extract(line, '$.i') AS lists,
  json_extract(line, '$.sc') AS score, json_extract(line, '$.rs') AS research,
  json_extract(line, '$.ex') AS exploits, json_extract(line, '$.ix') AS points_to,
  json_extract(line, '$.cr') AS logins, json_extract(line, '$.d') AS detail,
  json_extract(line, '$.d.protocol') AS protocol, json_extract(line, '$.d.path') AS path,
  json_extract(line, '$.d.user_agent') AS user_agent,
  n AS repeats, line
FROM main.events
"""

ALLOWED = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION,
           getattr(sqlite3, "SQLITE_RECURSIVE", 33)}
ALLOWED_PRAGMAS = {"table_info", "table_xinfo", "index_list", "index_info"}
DENIED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}

EXAMPLES = [
    ("Busiest ports in the last hour",
     "SELECT port, count(*) AS records, count(DISTINCT ip) AS sources\nFROM ev\n"
     "WHERE ts > unixepoch() - 3600 AND port IS NOT NULL\nGROUP BY port ORDER BY sources DESC "
     "LIMIT 20"),
    ("Sources that came back on most days",
     "SELECT ip, count(*) AS days, sum(n) AS records, max(org) AS org\n"
     "FROM memory.source_days GROUP BY ip ORDER BY days DESC LIMIT 50"),
    ("HTTP paths and how many sources asked for them",
     "SELECT path, count(DISTINCT ip) AS sources, count(*) AS requests\nFROM ev\n"
     "WHERE protocol = 'http' GROUP BY path ORDER BY sources DESC LIMIT 50"),
    ("Passwords tried, by number of sources",
     "SELECT json_extract(l.value, '$[2]') AS password, count(DISTINCT ip) AS sources\n"
     "FROM ev, json_each(ev.logins) AS l\nGROUP BY password ORDER BY sources DESC LIMIT 50"),
    ("Download servers named in payloads",
     "SELECT h.value AS host, count(DISTINCT ip) AS sources, min(time) AS first\n"
     "FROM ev, json_each(ev.points_to, '$.hosts') AS h\nGROUP BY host ORDER BY sources DESC"),
    ("Records per hour and kind, last day",
     "SELECT strftime('%Y-%m-%d %H:00', time) AS hour, kind, count(*) AS records\nFROM ev\n"
     "WHERE ts > unixepoch() - 86400 GROUP BY hour, kind ORDER BY hour"),
]


class QueryError(Exception):
    pass


def _authorizer(action: int, arg1: Any, arg2: Any, _db: Any, _trigger: Any) -> int:
    if action in ALLOWED:
        if action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() in DENIED_FUNCTIONS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_PRAGMA and str(arg1).lower() in ALLOWED_PRAGMAS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, str) and len(value) > MAX_CELL:
        return value[:MAX_CELL] + "…"
    return value


class SqlConsole:
    def __init__(self, history: Path, memory: Path | None) -> None:
        self.history = history
        self.memory = memory

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(f"file:{self.history}?mode=ro", uri=True, check_same_thread=False)
        db.execute("PRAGMA temp_store = MEMORY")
        db.execute(EV_VIEW)
        if self.memory is not None and self.memory.exists():
            db.execute("ATTACH DATABASE ? AS memory", (f"file:{self.memory}?mode=ro",))
        db.execute("PRAGMA query_only = ON")
        db.set_authorizer(_authorizer)
        return db

    def run(self, query: str, max_rows: int = MAX_ROWS) -> dict[str, Any]:
        query = query.strip().rstrip(";").strip()
        if not query:
            raise QueryError("the query is empty")
        if len(query) > MAX_QUERY:
            raise QueryError(f"the query is longer than {MAX_QUERY} characters")
        try:
            db = self._connect()
        except sqlite3.Error as exc:
            raise QueryError(f"the history cannot be opened: {exc}") from exc
        started = time.monotonic()
        deadline = started + TIME_LIMIT_S
        db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)
        try:
            cur = db.execute(query)
            columns = [c[0] for c in cur.description or ()]
            rows = cur.fetchmany(max_rows + 1)
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc):
                raise QueryError(f"stopped after {TIME_LIMIT_S:g} seconds: narrow the query "
                                 "(a time range on ts uses the index)") from exc
            raise QueryError(str(exc)) from exc
        except (sqlite3.Error, sqlite3.Warning) as exc:
            # Warning: "You can only execute one statement at a time."
            raise QueryError(str(exc)) from exc
        finally:
            db.close()
        more = len(rows) > max_rows
        return {"columns": columns, "rows": [[_cell(v) for v in r] for r in rows[:max_rows]],
                "more": more, "ms": round((time.monotonic() - started) * 1000)}

    def schema(self) -> dict[str, Any]:
        db = self._connect()
        try:
            out = []
            for schema in ("main", "temp", "memory"):
                try:
                    names = db.execute(
                        f"SELECT name, type FROM {schema}.sqlite_master "  # noqa: S608
                        "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
                        "ORDER BY name").fetchall()
                except sqlite3.Error:
                    continue
                for name, kind in names:
                    if schema == "main" and name in ("cursors", "views"):
                        continue
                    cols = [r[1] for r in db.execute(f"PRAGMA {schema}.table_info({name})")]
                    shown = name if schema != "memory" else f"memory.{name}"
                    out.append({"name": shown, "type": kind, "columns": cols})
            return {"tables": out, "examples": [{"title": t, "query": q} for t, q in EXAMPLES],
                    "max_rows": MAX_ROWS, "time_limit_s": TIME_LIMIT_S}
        finally:
            db.close()
