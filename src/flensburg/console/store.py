"""On-disk state of the console (SQLite in data_dir): recent records, cursors, alerts, views.

Records are kept for ``history.hours`` and at most ``history.max_mb``, so the console comes
back with its picture after a restart, resumes each antenna exactly where it was, and can
answer exports and address lists over the whole period.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .config import HistoryConfig
from .tarpit import query as tarpit_query

log = logging.getLogger(__name__)

VIEW_NAME = re.compile(r"^[\w .,()+-]{1,60}$")
LABEL = re.compile(r"^[\w .:/+-]{0,40}$")
NOTE_TARGET = re.compile(r"^(ip:[0-9a-fA-F.:]{2,45}|pattern:[0-9a-f]{16})$")
MAX_NOTE = 4000
MAX_NOTES = 20_000
MAX_VIEWS = 200
MAX_QUERY = 16_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, line TEXT NOT NULL,
                                   ip TEXT, n INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE TABLE IF NOT EXISTS cursors (antenna TEXT PRIMARY KEY, last_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts REAL NOT NULL, line TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS views (name TEXT PRIMARY KEY, query TEXT NOT NULL, updated REAL);
CREATE TABLE IF NOT EXISTS notes (target TEXT PRIMARY KEY, label TEXT NOT NULL, note TEXT NOT NULL,
                                  updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS watch (address TEXT PRIMARY KEY, note TEXT NOT NULL,
                                  added REAL NOT NULL);
"""


def set_aside(path: Path) -> list[Path]:
    """Move a damaged database and its WAL files out of the way, keeping them for a look."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    moved = []
    for suffix in ("", "-wal", "-shm"):
        f = path.with_name(path.name + suffix)
        if f.exists():
            target = f.with_name(f"{f.name}.broken-{stamp}")
            f.replace(target)
            moved.append(target)
    return moved


class Store:
    def __init__(self, cfg: HistoryConfig, data_dir: Path) -> None:
        self.cfg = cfg
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "console.db"
        self.lock = threading.Lock()
        self.reset_reason: str | None = None
        try:
            self._open()
            self.cursors()  # read something, so a damaged file shows now
        except sqlite3.DatabaseError as exc:
            self.reset(exc)
        self.pending: list[tuple[int, float, str, str | None]] = []
        self.pending_cursors: dict[str, int] = {}
        self.pending_rolled: dict[int, tuple[int, float, str, str | None, int]] = {}

    def _open(self) -> None:
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        with self.lock:
            self.db.execute("PRAGMA auto_vacuum = INCREMENTAL")
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = NORMAL")
            # Sorts and temporary tables in memory: the container's root file system,
            # /tmp included, may be read-only.
            self.db.execute("PRAGMA temp_store = MEMORY")
            self.db.executescript(SCHEMA)
            columns = {r[1] for r in self.db.execute("PRAGMA table_info(events)")}
            if "ip" not in columns:  # databases made by an earlier version
                self.db.execute("ALTER TABLE events ADD COLUMN ip TEXT")
            if "n" not in columns:
                self.db.execute("ALTER TABLE events ADD COLUMN n INTEGER NOT NULL DEFAULT 1")
            self.db.execute("CREATE INDEX IF NOT EXISTS events_ip ON events (ip, id)")

    def reset(self, exc: Exception) -> None:
        """Start a new database when the old one cannot be read (it is kept aside)."""
        with contextlib.suppress(Exception):
            self.db.close()
        moved = set_aside(self.path)
        self.reset_reason = f"{exc}; the old file was moved to {moved[0].name if moved else '-'}"
        log.error("console.db cannot be read (%s): starting a new one, old file kept as %s",
                  exc, ", ".join(m.name for m in moved) or "-")
        self._open()

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # -- events -------------------------------------------------------------------------------

    def add(self, event_id: int, ts: float, line: str, ip: str | None = None) -> None:
        if self.cfg.enabled:
            self.pending.append((event_id, ts, line, ip))

    def put_rolled(self, event: dict[str, Any]) -> None:
        """Write a rolled record (see ``repeats``), replacing its earlier version."""
        if self.cfg.enabled:
            line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
            self.pending_rolled[event["id"]] = (event["id"], event["t"], line,
                                                event.get("ip") or None, event["rl"]["n"])

    def cursor(self, antenna: str, seq: int) -> None:
        self.pending_cursors[antenna] = seq

    def flush(self) -> int:
        rows, self.pending = self.pending, []
        cursors, self.pending_cursors = self.pending_cursors, {}
        rolled, self.pending_rolled = self.pending_rolled, {}
        if not rows and not cursors and not rolled:
            return 0
        with self.lock:
            self.db.execute("BEGIN")
            self.db.executemany(
                "INSERT OR REPLACE INTO events (id, ts, line, ip) VALUES (?, ?, ?, ?)", rows)
            self.db.executemany("INSERT OR REPLACE INTO events (id, ts, line, ip, n) "
                                "VALUES (?, ?, ?, ?, ?)", list(rolled.values()))
            self.db.executemany("INSERT OR REPLACE INTO cursors VALUES (?, ?)",
                                list(cursors.items()))
            self.db.execute("COMMIT")
        return len(rows) + len(rolled)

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
            rows = self.db.execute("SELECT line FROM events ORDER BY id DESC LIMIT ?",
                                   (limit,)).fetchall()
        return [r[0] for r in reversed(rows)]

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

    def tarpit(self, since: float) -> tuple[list[tuple], dict[int, int]]:
        """Tarpit records from ``since`` on, and how many sources knocked on those ports."""
        with self.lock:
            return tarpit_query(self.db, since)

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

    # -- notes and labels -----------------------------------------------------------------

    def notes(self) -> dict[str, dict]:
        with self.lock:
            rows = self.db.execute("SELECT target, label, note, updated FROM notes").fetchall()
        return {t: {"label": lab, "note": n, "updated": u} for t, lab, n, u in rows}

    def labels(self) -> dict[str, str]:
        with self.lock:
            return dict(self.db.execute("SELECT target, label FROM notes WHERE label != ''"))

    def save_note(self, target: str, label: str, note: str) -> None:
        check_note(target, label, note)
        with self.lock:
            if not label and not note:
                self.db.execute("DELETE FROM notes WHERE target = ?", (target,))
                return
            exists = self.db.execute("SELECT 1 FROM notes WHERE target = ?", (target,)).fetchone()
            count = self.db.execute("SELECT count(*) FROM notes").fetchone()[0]
            if not exists and count >= MAX_NOTES:
                raise ValueError(f"at most {MAX_NOTES} notes")
            self.db.execute("INSERT OR REPLACE INTO notes VALUES (?, ?, ?, ?)",
                            (target, label.strip(), note, time.time()))

    def watched(self) -> list[tuple[str, str, float]]:
        with self.lock:
            return self.db.execute("SELECT address, note, added FROM watch").fetchall()

    def save_watch(self, address: str, note: str, added: float) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO watch VALUES (?, ?, ?)",
                            (address, note, added))

    def delete_watch(self, address: str) -> None:
        with self.lock:
            self.db.execute("DELETE FROM watch WHERE address = ?", (address,))

    def counts_by_ip(self, since: float) -> dict[str, int]:
        """Records per source address in the history from ``since`` on."""
        with self.lock:
            rows = self.db.execute("SELECT ip, sum(n) FROM events WHERE ts >= ? GROUP BY ip",
                                   (since,)).fetchall()
        return {ip: n for ip, n in rows if ip}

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



def check_note(target: str, label: str, note: str) -> None:
    if not NOTE_TARGET.match(target):
        raise ValueError("notes are for ip:<address> or pattern:<id>")
    if not LABEL.match(label):
        raise ValueError("labels: up to 40 letters, digits, spaces and . : / + -")
    if len(note) > MAX_NOTE:
        raise ValueError(f"notes are limited to {MAX_NOTE} characters")
