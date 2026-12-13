"""On-disk state of the console (SQLite in data_dir): recent records, cursors, alerts, views.

Records are kept for ``history.hours`` and at most ``history.max_mb``, so the console comes
back with its picture after a restart, resumes each antenna exactly where it was, and can
answer exports and address lists over the whole period.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path

from .config import HistoryConfig

VIEW_NAME = re.compile(r"^[\w .,()+-]{1,60}$")
MAX_VIEWS = 200
MAX_QUERY = 16_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, line TEXT NOT NULL,
                                   ip TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE TABLE IF NOT EXISTS cursors (antenna TEXT PRIMARY KEY, last_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts REAL NOT NULL, line TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS views (name TEXT PRIMARY KEY, query TEXT NOT NULL, updated REAL);
"""


class Store:
    def __init__(self, cfg: HistoryConfig, data_dir: Path) -> None:
        self.cfg = cfg
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "console.db"
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA auto_vacuum = INCREMENTAL")
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = NORMAL")
            self.db.executescript(SCHEMA)
            columns = {r[1] for r in self.db.execute("PRAGMA table_info(events)")}
            if "ip" not in columns:  # databases made by an earlier version
                self.db.execute("ALTER TABLE events ADD COLUMN ip TEXT")
            self.db.execute("CREATE INDEX IF NOT EXISTS events_ip ON events (ip, id)")
        self.pending: list[tuple[int, float, str, str | None]] = []
        self.pending_cursors: dict[str, int] = {}

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # -- events -------------------------------------------------------------------------------

    def add(self, event_id: int, ts: float, line: str, ip: str | None = None) -> None:
        if self.cfg.enabled:
            self.pending.append((event_id, ts, line, ip))

    def cursor(self, antenna: str, seq: int) -> None:
        self.pending_cursors[antenna] = seq

    def flush(self) -> int:
        rows, self.pending = self.pending, []
        cursors, self.pending_cursors = self.pending_cursors, {}
        if not rows and not cursors:
            return 0
        with self.lock:
            self.db.execute("BEGIN")
            self.db.executemany(
                "INSERT OR REPLACE INTO events (id, ts, line, ip) VALUES (?, ?, ?, ?)", rows)
            self.db.executemany("INSERT OR REPLACE INTO cursors VALUES (?, ?)",
                                list(cursors.items()))
            self.db.execute("COMMIT")
        return len(rows)

    def last_id(self) -> int:
        with self.lock:
            row = self.db.execute(
                "SELECT max(m) FROM (SELECT max(id) AS m FROM events "
                "UNION ALL SELECT max(id) FROM alerts)").fetchone()
        return int(row[0] or 0)

    def cursors(self) -> dict[str, int]:
        with self.lock:
            return dict(self.db.execute("SELECT antenna, last_seq FROM cursors"))

    def recent(self, limit: int) -> list[str]:
        """The last ``limit`` records, oldest first."""
        with self.lock:
            rows = self.db.execute(
                "SELECT line FROM (SELECT id, line FROM events ORDER BY id DESC LIMIT ?) "
                "ORDER BY id", (limit,)).fetchall()
        return [r[0] for r in rows]

    def since(self, ts: float, batch: int = 5000) -> Iterator[list[str]]:
        """Records from ``ts`` on, oldest first, in batches."""
        last = 0
        while True:
            with self.lock:
                rows = self.db.execute(
                    "SELECT id, line FROM events WHERE ts >= ? AND id > ? ORDER BY id LIMIT ?",
                    (ts, last, batch)).fetchall()
            if not rows:
                return
            last = rows[-1][0]
            yield [r[1] for r in rows]

    def records_of(self, ip: str, limit: int = 2000) -> list[str]:
        """The last ``limit`` records of one source, oldest first."""
        with self.lock:
            rows = self.db.execute(
                "SELECT line FROM (SELECT id, line FROM events WHERE ip = ? "
                "ORDER BY id DESC LIMIT ?) ORDER BY id", (ip, limit)).fetchall()
        return [r[0] for r in rows]

    def size_bytes(self) -> int:
        with self.lock:
            pages = self.db.execute("PRAGMA page_count").fetchone()[0]
            free = self.db.execute("PRAGMA freelist_count").fetchone()[0]
            size = self.db.execute("PRAGMA page_size").fetchone()[0]
        return (pages - free) * size

    def count(self) -> int:
        with self.lock:
            return int(self.db.execute("SELECT count(*) FROM events").fetchone()[0])

    def enforce_retention(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        removed = 0
        with self.lock:
            cur = self.db.execute("DELETE FROM events WHERE ts < ?",
                                  (now - self.cfg.hours * 3600,))
            removed += cur.rowcount
            self.db.execute("DELETE FROM alerts WHERE ts < ?", (now - 30 * 86400,))
        limit = self.cfg.max_mb * 1024 * 1024
        while self.size_bytes() > limit:
            with self.lock:
                total = self.db.execute("SELECT count(*) FROM events").fetchone()[0]
                if not total:
                    break
                cur = self.db.execute(
                    "DELETE FROM events WHERE id IN "
                    "(SELECT id FROM events ORDER BY id LIMIT ?)", (max(1, total // 10),))
                removed += cur.rowcount
        if removed:
            with self.lock:
                self.db.execute("PRAGMA incremental_vacuum")
        return removed

    # -- alerts -------------------------------------------------------------------------------

    def add_alert(self, alert_id: int, ts: float, line: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO alerts VALUES (?, ?, ?)", (alert_id, ts, line))

    def alerts(self, limit: int) -> list[str]:
        with self.lock:
            rows = self.db.execute(
                "SELECT line FROM (SELECT id, line FROM alerts ORDER BY id DESC LIMIT ?) "
                "ORDER BY id", (limit,)).fetchall()
        return [r[0] for r in rows]

    # -- views --------------------------------------------------------------------------------

    def views(self) -> dict[str, str]:
        with self.lock:
            return dict(self.db.execute("SELECT name, query FROM views ORDER BY name"))

    def view(self, name: str) -> str | None:
        with self.lock:
            row = self.db.execute("SELECT query FROM views WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def save_view(self, name: str, query: str) -> None:
        if not VIEW_NAME.match(name):
            raise ValueError("view names: letters, digits, spaces and . , ( ) + - (at most 60)")
        if len(query) > MAX_QUERY:
            raise ValueError("view too long")
        with self.lock:
            exists = self.db.execute("SELECT 1 FROM views WHERE name = ?", (name,)).fetchone()
            count = self.db.execute("SELECT count(*) FROM views").fetchone()[0]
            if not exists and count >= MAX_VIEWS:
                raise ValueError(f"at most {MAX_VIEWS} views")
            self.db.execute("INSERT OR REPLACE INTO views VALUES (?, ?, ?)",
                            (name, query, time.time()))

    def delete_view(self, name: str) -> bool:
        with self.lock:
            return self.db.execute("DELETE FROM views WHERE name = ?", (name,)).rowcount > 0


async def run_store(store: Store) -> None:
    """Flush every second, apply retention every ten minutes."""
    last_retention = 0.0
    try:
        while True:
            await asyncio.sleep(1.0)
            await asyncio.to_thread(store.flush)
            if time.monotonic() - last_retention > 600:
                last_retention = time.monotonic()
                await asyncio.to_thread(store.enforce_retention)
    finally:
        with contextlib.suppress(sqlite3.Error):
            store.flush()

