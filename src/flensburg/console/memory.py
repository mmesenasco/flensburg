"""Long memory: one line per source per day, and per pattern per day, kept for weeks.

The full records stay for ``history.hours``; this keeps what an investigation needs over a
longer time, in a separate database (``memory.db`` in ``data_dir``): on which days a source came
back, what it touched, which patterns it was part of, when a pattern was first seen.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import sqlite3
import statistics
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import MemoryConfig
from .correlate import cred_label, server_notes
from .store import set_aside
from .tags import verdict

log = logging.getLogger(__name__)

DAY = 86400
MAX_PORTS = 32
MAX_PATTERNS = 16
MAX_DAY_MEMBERS = 20_000
MAX_HOUR_LOGINS = 200  # logins that led to a download, counted by name in one hour
MAX_SERVERS = 50
# Ports counted by hour and by day for the trends: a fixed list of known services, because a sweep
# over every port would otherwise make thousands of rows an hour.
TREND_PORTS = frozenset({
    21, 22, 23, 25, 53, 80, 81, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445, 502, 554, 1080,
    1433, 1521, 1723, 1883, 1900, 2222, 2323, 2375, 3128, 3306, 3389, 5060, 5432, 5555, 5900, 5985,
    6379, 7547, 8000, 8080, 8081, 8443, 8728, 8888, 9200, 10250, 11211, 27017, 37215, 52869})

SCHEMA = """
CREATE TABLE IF NOT EXISTS source_days (
    ip TEXT NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL, first REAL, last REAL,
    kinds TEXT, ports TEXT, patterns TEXT, antennas TEXT,
    cc TEXT, asn INTEGER, org TEXT, listed TEXT, research TEXT,
    PRIMARY KEY (ip, day));
CREATE INDEX IF NOT EXISTS source_days_day ON source_days (day);
CREATE TABLE IF NOT EXISTS pattern_days (
    id TEXT NOT NULL, day INTEGER NOT NULL, sources INTEGER NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY (id, day));
CREATE INDEX IF NOT EXISTS pattern_days_day ON pattern_days (day);
CREATE TABLE IF NOT EXISTS hour_counts (
    hour INTEGER NOT NULL, key TEXT NOT NULL, records INTEGER NOT NULL,
    sources INTEGER NOT NULL, PRIMARY KEY (hour, key));
CREATE TABLE IF NOT EXISTS day_counts (
    day INTEGER NOT NULL, key TEXT NOT NULL, records INTEGER NOT NULL,
    sources INTEGER NOT NULL, PRIMARY KEY (day, key));
CREATE INDEX IF NOT EXISTS day_counts_day ON day_counts (day);
CREATE TABLE IF NOT EXISTS tag_days (
    tag TEXT NOT NULL, day INTEGER NOT NULL, sources INTEGER NOT NULL,
    PRIMARY KEY (tag, day));
CREATE TABLE IF NOT EXISTS patterns_seen (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, first REAL NOT NULL,
    last REAL NOT NULL, alerted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS server_notes (id TEXT PRIMARY KEY, notes TEXT NOT NULL);
"""


def daily_habit(firsts: list[float]) -> dict[str, Any] | None:
    """Whether a source starts at about the same time every day it comes (UTC)."""
    if len(firsts) < 4:
        return None
    angles = [(f % DAY) / DAY * 2 * math.pi for f in firsts]
    x = sum(math.cos(a) for a in angles) / len(angles)
    y = sum(math.sin(a) for a in angles) / len(angles)
    r = math.hypot(x, y)
    if r <= 0:
        return None
    spread_s = math.sqrt(-2 * math.log(r)) / (2 * math.pi) * DAY if r < 1 else 0.0
    mean_s = (math.atan2(y, x) % (2 * math.pi)) / (2 * math.pi) * DAY
    return {"days": len(firsts), "time_utc": time.strftime("%H:%M", time.gmtime(mean_s)),
            "spread_min": round(spread_s / 60), "regular": spread_s <= 45 * 60}


def day_of(t: float) -> int:
    return int(t // DAY)


@dataclass
class SourceDay:
    n: int = 0
    first: float = 0.0
    last: float = 0.0
    kinds: Counter = field(default_factory=Counter)
    ports: Counter = field(default_factory=Counter)
    patterns: set = field(default_factory=set)
    antennas: set = field(default_factory=set)
    cc: str | None = None
    asn: int | None = None
    org: str | None = None
    listed: set = field(default_factory=set)
    research: str | None = None


@dataclass
class PatternDay:
    kind: str
    label: str
    members: set = field(default_factory=set)
    records: int = 0
    first: float = 0.0
    last: float = 0.0


class LongMemory:
    def __init__(self, cfg: MemoryConfig, data_dir: Path) -> None:
        self.cfg = cfg
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "memory.db"
        self.lock = threading.Lock()
        self.reset_reason: str | None = None
        self.db: sqlite3.Connection | None = None
        self.sources: dict[tuple[str, int], SourceDay] = {}
        self.patterns: dict[tuple[str, int], PatternDay] = {}
        self.dirty_sources: set[tuple[str, int]] = set()
        self.dirty_patterns: set[tuple[str, int]] = set()
        # Each source's first sighting and last day in memory, to tell new and returning ones.
        self.ip_first: dict[str, float] = {}
        self.notes: dict[str, dict[str, list]] = {}  # server -> its ports and markers
        self.dirty_notes: set[str] = set()
        self.earliest: float | None = None  # the first record this memory still knows of
        self.ip_last_day: dict[str, int] = {}
        # (epoch hour, key) -> [records, sources]; key is "*", "cc:XX" or "as:N"
        self.hours: dict[tuple[int, str], list] = {}
        self.dirty_hours: set[tuple[int, str]] = set()
        # (tag, day) -> sources that had the tag that day
        self.tag_members: dict[tuple[str, int], set] = {}
        self.dirty_tags: set[tuple[str, int]] = set()
        self.first_seen: dict[str, float] = {}
        self.alerted: set[str] = set()
        self.started_day: int | None = None
        try:
            self._open()
            self._load_today()
        except sqlite3.DatabaseError as exc:
            # Start a new memory when the old one cannot be read (it is kept aside).
            with contextlib.suppress(Exception):
                if self.db is not None:
                    self.db.close()
            moved = set_aside(self.path)
            kept = moved[0].name if moved else "-"
            self.reset_reason = f"{exc}; the old file was moved to {kept}"
            log.error("memory.db cannot be read (%s): starting a new one", exc)
            self.sources, self.patterns = {}, {}
            self.first_seen, self.alerted = {}, set()
            self.ip_first, self.ip_last_day, self.earliest = {}, {}, None
            self._open()
            self._load_today()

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

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # -- feeding --------------------------------------------------------------------------

    def observe(self, e: dict[str, Any], joined: list[tuple[str, str, str]]) -> None:
        """Count one enriched record (not summaries) and the patterns it joined."""
        if not self.cfg.enabled or e.get("k") == "summary" or not e.get("ip"):
            return
        t = float(e.get("t", time.time()))
        day = day_of(t)
        if self.started_day is None or day < self.started_day:
            self.started_day = day
        if e["ip"] not in self.ip_first or t < self.ip_first[e["ip"]]:
            self.ip_first[e["ip"]] = t
            if self.earliest is None or t < self.earliest:
                self.earliest = t
        if day > self.ip_last_day.get(e["ip"], -1):
            self.ip_last_day[e["ip"]] = day
        key = (e["ip"], day)
        s = self.sources.get(key)
        if s is None:
            s = self.sources[key] = SourceDay(first=t, last=t)
        s.n += 1
        s.first, s.last = min(s.first, t), max(s.last, t)
        s.kinds[e.get("k", "")] += 1
        port = e.get("dp")
        if isinstance(port, int) and (port in s.ports or len(s.ports) < MAX_PORTS):
            s.ports[port] += 1
        s.antennas.add(e.get("a", ""))
        geo = e.get("g") or {}
        if geo:
            s.cc, s.asn, s.org = geo.get("cc"), geo.get("asn"), geo.get("org")
        s.listed.update(e.get("i") or ())
        if e.get("rs"):
            s.research = e["rs"]
        self.dirty_sources.add(key)
        for tag in e.get("tg") or ():
            members = self.tag_members.setdefault((tag, day), set())
            if e["ip"] not in members and len(members) < MAX_DAY_MEMBERS:
                members.add(e["ip"])
                self.dirty_tags.add((tag, day))
        hour = int(t // 3600)
        cat = e.get("ct")
        lvl = e.get("iv") or 0  # the hub leaves level 0 out of the record
        vrd = verdict(e.get("tg") or (), e.get("rs"), bool(e.get("i")))
        delivery = self._delivery(e, joined, hour)
        for hkey in (*delivery, "*", f"cc:{s.cc}" if s.cc else None,
                     f"as:{s.asn}" if s.asn else None,
                     f"cat:{cat}" if cat else None, f"v:{vrd}",
                     f"lvl:{lvl}", f"dp:{port}" if port in TREND_PORTS else None):
            if hkey is None:
                continue
            h = self.hours.get((hour, hkey))
            if h is None:
                h = self.hours[(hour, hkey)] = [0, set()]
            h[0] += 1
            if len(h[1]) < MAX_DAY_MEMBERS:
                h[1].add(e["ip"])
            self.dirty_hours.add((hour, hkey))
        for pid, kind, label in joined:
            # A source that tries many logins fills its list with them: leave room for the
            # servers it points to, which tell the story of a campaign.
            if len(s.patterns) < MAX_PATTERNS or (kind in ("host", "dropper")
                                                  and len(s.patterns) < 2 * MAX_PATTERNS):
                s.patterns.add(pid)
            pkey = (pid, day)
            p = self.patterns.get(pkey)
            if p is None:
                p = self.patterns[pkey] = PatternDay(kind, label, first=t, last=t)
            p.records += 1
            p.first, p.last = min(p.first, t), max(p.last, t)
            if len(p.members) < MAX_DAY_MEMBERS:
                p.members.add(e["ip"])
            self.dirty_patterns.add(pkey)
            if pid not in self.first_seen:
                self.first_seen[pid] = t
        if e.get("k") == "session":
            self._note_servers((e.get("d") or {}).get("commands") or [], joined)

    def _note_servers(self, commands: list, joined: list[tuple[str, str, str]]) -> None:
        """Keep the ports and the latest markers seen with each server."""
        servers = [(pid, label.split(" · ")[0]) for pid, kind, label in joined if kind == "host"]
        if not servers:
            return
        ports, markers = server_notes(commands)
        for pid, host in servers:
            known = self.notes.get(pid)
            if known is None:
                row = self._notes_of(pid)
                known = self.notes[pid] = row or {"ports": [], "markers": []}
            new_ports = [p for p in sorted(ports.get(host, ())) if p not in known["ports"]]
            new_marks = [m for m in markers if m not in known["markers"]]
            if new_ports or new_marks:
                known["ports"] = [*known["ports"], *new_ports][-6:]
                known["markers"] = [*known["markers"], *new_marks][-6:]
                self.dirty_notes.add(pid)
        while len(self.notes) > 2000:
            old = next(iter(self.notes))
            if old in self.dirty_notes:
                break
            del self.notes[old]

    def _notes_of(self, pid: str) -> dict[str, list] | None:
        with self.lock:
            row = self.db.execute("SELECT notes FROM server_notes WHERE id = ?",
                                  (pid,)).fetchone()
        return json.loads(row[0]) if row else None

    def _delivery(self, e: dict[str, Any], joined: list[tuple[str, str, str]],
                  hour: int) -> tuple[str, ...]:
        """The hourly keys of a session that got in and then sent a download command: all of
        them, and by the login that opened the door."""
        d = e.get("d") or {}
        if not d.get("logged_in") or not any(kind == "dropper" for _, kind, _ in joined):
            return ()
        acc = d.get("accepted")
        if not isinstance(acc, list | tuple) or len(acc) != 2:
            return ("dl:*",)
        key = "dl:" + cred_label(str(acc[0]), str(acc[1]))
        if (hour, key) not in self.hours:
            named = sum(1 for h, k in self.hours if h == hour and k.startswith("dl:"))
            if named >= MAX_HOUR_LOGINS:
                key = "dl:(others)"
        return ("dl:*", key)

    def observe_port_sets(self, port_sets: dict[str, tuple[str, list[str], int]],
                          now: float) -> None:
        """Port-set patterns are found by grouping, not per record: count today's members."""
        day = day_of(now)
        for pid, (label, members, records) in port_sets.items():
            pkey = (pid, day)
            p = self.patterns.get(pkey)
            if p is None:
                p = self.patterns[pkey] = PatternDay("ports", label, first=now, last=now)
            p.members.update(members[:MAX_DAY_MEMBERS])
            p.records = max(p.records, records)
            p.last = now
            self.dirty_patterns.add(pkey)
            self.first_seen.setdefault(pid, now)

    # -- persistence ----------------------------------------------------------------------

    def _load_today(self) -> None:
        """Continue today's counts after a restart, and know which patterns are old."""
        today = day_of(time.time())
        with self.lock:
            rows = self.db.execute("SELECT * FROM source_days WHERE day >= ?",
                                   (today - 1,)).fetchall()
            prow = self.db.execute("SELECT id, day, records FROM pattern_days WHERE day >= ?",
                                   (today - 1,)).fetchall()
            seen = self.db.execute("SELECT id, kind, label, first, alerted FROM patterns_seen"
                                   ).fetchall()
            first_day = self.db.execute("SELECT min(day) FROM source_days").fetchone()[0]
            known = self.db.execute("SELECT ip, min(first), max(day) FROM source_days "
                                    "GROUP BY ip").fetchall()
        for ip, first, last in known:
            self.ip_first[ip] = first
            self.ip_last_day[ip] = last
        self.earliest = min((t for t in self.ip_first.values() if t is not None), default=None)

        self.started_day = first_day if first_day is not None else today
        labels = {}
        for pid, kind, label, first, alerted in seen:
            self.first_seen[pid] = first
            labels[pid] = (kind, label)
            if alerted:
                self.alerted.add(pid)
        for (ip, day, n, first, last, kinds, ports, patterns, antennas, cc, asn, org, listed,
             research) in rows:
            s = SourceDay(n=n, first=first, last=last, kinds=Counter(json.loads(kinds or "{}")),
                          ports=Counter({int(k): v for k, v in json.loads(ports or "{}").items()}),
                          patterns=set(json.loads(patterns or "[]")),
                          antennas=set(json.loads(antennas or "[]")), cc=cc, asn=asn, org=org,
                          listed=set(json.loads(listed or "[]")), research=research)
            self.sources[(ip, day)] = s
            for pid in s.patterns:
                kind, label = labels.get(pid, ("", ""))
                p = self.patterns.setdefault((pid, day), PatternDay(kind, label, first=first,
                                                                    last=last))
                p.members.add(ip)
        for pid, day, records in prow:
            p = self.patterns.get((pid, day))
            if p is not None:
                p.records = max(p.records, records)

    def flush(self) -> None:
        self.write(self.collect())

    def collect(self) -> tuple[list, ...]:
        """Rows to write for what changed (call from the thread that feeds the memory)."""
        tkeys, self.dirty_tags = self.dirty_tags, set()
        trows = [(k[0], k[1], len(self.tag_members[k])) for k in tkeys if k in self.tag_members]
        today_ = day_of(time.time())
        self.tag_members = {k: v for k, v in self.tag_members.items() if k[1] >= today_ - 1}
        hkeys, self.dirty_hours = self.dirty_hours, set()
        hrows = [(k[0], k[1], self.hours[k][0], len(self.hours[k][1]))
                 for k in hkeys if k in self.hours]
        current = int(time.time() // 3600)
        self.hours = {k: v for k, v in self.hours.items() if k[0] >= current - 1}
        skeys, self.dirty_sources = self.dirty_sources, set()
        pkeys, self.dirty_patterns = self.dirty_patterns, set()
        srows = []
        for key in skeys:
            s = self.sources.get(key)
            if s is None:
                continue
            srows.append((key[0], key[1], s.n, s.first, s.last, json.dumps(dict(s.kinds)),
                          json.dumps({str(p): c for p, c in s.ports.most_common()}),
                          json.dumps(sorted(s.patterns)), json.dumps(sorted(s.antennas)),
                          s.cc, s.asn, s.org, json.dumps(sorted(s.listed)), s.research))
        prows, seen = [], []
        for key in pkeys:
            p = self.patterns.get(key)
            if p is None:
                continue
            prows.append((key[0], key[1], len(p.members), p.records))
            seen.append((key[0], p.kind, p.label, self.first_seen.get(key[0], p.first), p.last))
        # Keep only today and yesterday in memory: older days are complete on disk.
        today = day_of(time.time())
        self.sources = {k: v for k, v in self.sources.items() if k[1] >= today - 1}
        self.patterns = {k: v for k, v in self.patterns.items() if k[1] >= today - 1}
        nkeys, self.dirty_notes = self.dirty_notes, set()
        nrows = [(pid, json.dumps(self.notes[pid])) for pid in nkeys if pid in self.notes]
        return srows, prows, seen, hrows, trows, nrows

    def write(self, rows: tuple[list, ...]) -> None:
        srows, prows, seen = rows[:3]
        hrows = rows[3] if len(rows) > 3 else []
        trows = rows[4] if len(rows) > 4 else []
        nrows = rows[5] if len(rows) > 5 else []
        if not srows and not prows and not hrows and not trows and not nrows:
            return
        with self.lock:
            self.db.execute("BEGIN")
            self.db.executemany(
                "INSERT OR REPLACE INTO source_days VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", srows)
            self.db.executemany("INSERT OR REPLACE INTO pattern_days VALUES (?,?,?,?)", prows)
            self.db.executemany(
                "INSERT INTO patterns_seen (id, kind, label, first, last) VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET last = max(last, excluded.last), "
                "first = min(first, excluded.first)", seen)
            self.db.executemany("INSERT OR REPLACE INTO hour_counts VALUES (?,?,?,?)", hrows)
            self.db.executemany("INSERT OR REPLACE INTO tag_days VALUES (?,?,?)", trows)
            self.db.executemany("INSERT OR REPLACE INTO server_notes VALUES (?,?)", nrows)
            self.db.execute("COMMIT")

    def mark_alerted(self, pid: str) -> None:
        self.alerted.add(pid)
        with self.lock:
            self.db.execute("UPDATE patterns_seen SET alerted = 1 WHERE id = ?", (pid,))

    def _day_counts(self, d: int) -> list[tuple[str, int, int]]:
        """One day's compact counts per key: records summed from the hourly counts, unique
        sources for the total and per country/ASN from the day's source rows (an exact daily
        union). Caller holds the lock."""
        recs = dict(self.db.execute(
            "SELECT key, sum(records) FROM hour_counts WHERE hour >= ? AND hour < ? GROUP BY key",
            (d * 24, (d + 1) * 24)).fetchall())
        src = {"*": self.db.execute(
            "SELECT count(*) FROM source_days WHERE day = ?", (d,)).fetchone()[0]}
        for val, n in self.db.execute(
                "SELECT cc, count(*) FROM source_days WHERE day = ? AND cc IS NOT NULL "
                "GROUP BY cc", (d,)).fetchall():
            src[f"cc:{val}"] = n
        for val, n in self.db.execute(
                "SELECT asn, count(*) FROM source_days WHERE day = ? AND asn IS NOT NULL "
                "GROUP BY asn", (d,)).fetchall():
            src[f"as:{val}"] = n
        # Keep only the top 20 countries, ASNs and logins by volume for the long term; the total,
        # categories, verdicts and levels are all kept. The hourly counts still hold the rest
        # for the medium-term window.
        keep = {k for k in recs if not k.startswith(("cc:", "as:", "dl:"))} | (
            {"dl:*"} & recs.keys())
        for pfx in ("cc:", "as:", "dl:"):
            ranked = sorted((k for k in recs if k.startswith(pfx) and k != "dl:*"),
                            key=lambda k: -recs[k])
            keep.update(ranked[:20])
        return [(key, records, src.get(key, 0)) for key, records in recs.items() if key in keep]

    def roll_days(self, now: float | None = None) -> int:
        """Roll each completed day's hourly counts into one compact daily row per key. The daily
        rows are what the long-term trends read, and they outlive both the hourly counts and the
        per-source rows."""
        today = day_of(now if now is not None else time.time())
        rolled = 0
        with self.lock:
            done = {r[0] for r in self.db.execute("SELECT DISTINCT day FROM day_counts")}
            days = sorted({h // 24 for (h,) in
                           self.db.execute("SELECT DISTINCT hour FROM hour_counts")})
            for d in days:
                if d >= today or d in done:
                    continue
                self.db.executemany("INSERT OR REPLACE INTO day_counts VALUES (?,?,?,?)",
                                    [(d, key, rec, src) for key, rec, src in self._day_counts(d)])
                rolled += 1
        return rolled

    def trend_series(self, from_t: float, to_t: float, granularity: str = "day") -> dict[str, Any]:
        """Time series of records and sources per key, for the long-term trends view. Daily rows
        come from the rollup; any day in range not yet rolled (today) is aggregated on the fly."""
        records: dict[str, list[int]] = {}
        sources: dict[str, list[int]] = {}
        with self.lock:
            if granularity == "hour":
                lo, hi = int(from_t // 3600), int(to_t // 3600)
                buckets = list(range(lo, hi + 1))
                idx = {b: i for i, b in enumerate(buckets)}
                rows = self.db.execute(
                    "SELECT hour, key, records, sources FROM hour_counts WHERE hour BETWEEN ? "
                    "AND ?", (lo, hi)).fetchall()
                unit = 3600
            else:
                today = day_of(time.time())
                lo, hi = day_of(from_t), day_of(to_t)
                buckets = list(range(lo, hi + 1))
                idx = {b: i for i, b in enumerate(buckets)}
                rolled = {r[0] for r in self.db.execute(
                    "SELECT DISTINCT day FROM day_counts WHERE day BETWEEN ? AND ?", (lo, hi))}
                rows = list(self.db.execute(
                    "SELECT day, key, records, sources FROM day_counts WHERE day BETWEEN ? AND ?",
                    (lo, hi)).fetchall())
                for d in buckets:
                    if d not in rolled and d <= today:
                        rows += [(d, key, rec, src) for key, rec, src in self._day_counts(d)]
                unit = DAY
        n = len(buckets)
        for bucket, key, rec, src in rows:
            i = idx.get(bucket)
            if i is None:
                continue
            records.setdefault(key, [0] * n)[i] += rec
            if src:
                sources.setdefault(key, [0] * n)[i] += src
        return {"granularity": granularity, "unit": unit,
                "buckets": [b * unit for b in buckets],
                "records": records, "sources": sources}

    def enforce_retention(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        self.roll_days(now)
        oldest = day_of(now) - self.cfg.days
        hour_oldest = day_of(now) - self.cfg.hour_days
        trend_oldest = day_of(now) - self.cfg.trend_days
        with self.lock:
            removed = self.db.execute("DELETE FROM source_days WHERE day < ?", (oldest,)).rowcount
            removed += self.db.execute("DELETE FROM pattern_days WHERE day < ?",
                                       (oldest,)).rowcount
            self.db.execute("DELETE FROM patterns_seen WHERE last < ?", (oldest * DAY,))
            self.db.execute("DELETE FROM server_notes WHERE id NOT IN "
                            "(SELECT id FROM patterns_seen)")
            removed += self.db.execute("DELETE FROM hour_counts WHERE hour < ?",
                                       (hour_oldest * 24,)).rowcount
            removed += self.db.execute("DELETE FROM tag_days WHERE day < ?",
                                       (trend_oldest,)).rowcount
            removed += self.db.execute("DELETE FROM day_counts WHERE day < ?",
                                       (trend_oldest,)).rowcount
        limit = self.cfg.max_mb * 1024 * 1024
        while self.size_bytes() > limit:
            with self.lock:
                first = self.db.execute("SELECT min(day) FROM source_days").fetchone()[0]
                if first is None or first >= day_of(now):
                    break
                removed += self.db.execute("DELETE FROM source_days WHERE day = ?",
                                           (first,)).rowcount
                self.db.execute("DELETE FROM pattern_days WHERE day <= ?", (first,))
        if removed:
            with self.lock:
                self.db.execute("PRAGMA incremental_vacuum")
                first = self.db.execute("SELECT min(day) FROM source_days").fetchone()[0]
            self.started_day = first if first is not None else day_of(now)
        return removed

    def size_bytes(self) -> int:
        with self.lock:
            pages = self.db.execute("PRAGMA page_count").fetchone()[0]
            free = self.db.execute("PRAGMA freelist_count").fetchone()[0]
            size = self.db.execute("PRAGMA page_size").fetchone()[0]
        return (pages - free) * size

    # -- questions ------------------------------------------------------------------------

    def source_history(self, ip: str) -> dict[str, Any]:
        with self.lock:
            rows = self.db.execute(
                "SELECT day, n, first, last, kinds, ports, patterns, antennas, listed "
                "FROM source_days WHERE ip = ? ORDER BY day", (ip,)).fetchall()
        days = [{"day": day * DAY, "n": n, "first": first, "last": last,
                 "kinds": json.loads(kinds or "{}"),
                 "ports": [[int(p), c] for p, c in json.loads(ports or "{}").items()][:8],
                 "patterns": len(json.loads(patterns or "[]")),
                 "antennas": json.loads(antennas or "[]"),
                 "listed": json.loads(listed or "[]")}
                for day, n, first, last, kinds, ports, patterns, antennas, listed in rows]
        return {"days": days, "since": (self.started_day or 0) * DAY,
                "first": days[0]["first"] if days else None,
                "last": days[-1]["last"] if days else None,
                "active_days": len(days), "records": sum(d["n"] for d in days),
                "daily": daily_habit([d["first"] for d in days if d["first"]])}

    def campaign(self, pid: str, limit: int = 5000) -> tuple[list[str], dict[str, dict[str, Any]]]:
        """The addresses that ever joined a pattern, over the whole long memory, and the servers
        they named: how one dropper moved from server to server."""
        with self.lock:
            ips = [ip for (ip,) in self.db.execute(
                "SELECT DISTINCT ip FROM source_days WHERE patterns LIKE ? LIMIT ?",
                (f'%"{pid}"%', limit))]
        return ips, self.servers(ips)

    def servers(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        """The servers these addresses named in what they sent, over the whole long memory:
        when each was first and last named by anyone, by how many of these addresses, and how
        many sources named it on its busiest day."""
        members: dict[str, set[str]] = {}
        with self.lock:
            kinds = {pid for (pid,) in self.db.execute(
                "SELECT id FROM patterns_seen WHERE kind = 'host'")}
            for ip in ips:
                for (patterns,) in self.db.execute(
                        "SELECT patterns FROM source_days WHERE ip = ?", (ip,)):
                    for pid in json.loads(patterns or "[]"):
                        if pid in kinds:
                            members.setdefault(pid, set()).add(ip)
            top = sorted(members, key=lambda p: -len(members[p]))[:MAX_SERVERS]
            out = {}
            for pid in top:
                label, first, last = self.db.execute(
                    "SELECT label, first, last FROM patterns_seen WHERE id = ?", (pid,)).fetchone()
                peak, records, days = self.db.execute(
                    "SELECT max(sources), sum(records), count(*) FROM pattern_days WHERE id = ?",
                    (pid,)).fetchone()
                out[pid] = {"id": pid, "host": label.split(" · ")[0], "first": first,
                            "last": last, "members": members[pid], "peak": peak or 0,
                            "records": records or 0, "days": days}
        for pid, row in out.items():
            row.update(self.notes.get(pid) or self._notes_of(pid) or {})
        return out

    def trends(self, now: float | None = None, days: int = 8, min_sources: int = 5,
               factor: float = 3.0) -> list[dict[str, Any]]:
        """Sources per tag per day, and the tags whose count today stands out against the
        median of the days before (counted only over days the memory has)."""
        now = time.time() if now is None else now
        today = day_of(now)
        first = max(today - days + 1, self.started_day if self.started_day is not None
                    else today)
        with self.lock:
            rows = self.db.execute(
                "SELECT tag, day, sources FROM tag_days WHERE day >= ?", (first,)).fetchall()
        by_tag: dict[str, dict[int, int]] = {}
        for tag, day, n in rows:
            by_tag.setdefault(tag, {})[day] = n
        # Today's counts are still in memory and may be ahead of the disk.
        for (tag, day), members in list(self.tag_members.items()):
            if day >= first:
                by_tag.setdefault(tag, {})[day] = max(len(members),
                                                       by_tag.get(tag, {}).get(day, 0))
        out = []
        for tag, counts in by_tag.items():
            series = [counts.get(d, 0) for d in range(first, today + 1)]
            before = series[:-1]
            base = statistics.median(before) if before else None
            now_n = series[-1]
            # A tag never seen on the days before is new (often a new feature of the console,
            # or a scanner that just got a name), not a surge: it is shown as such and does not
            # raise an alert.
            new = bool(before) and not any(before)
            spike = (not new and base is not None and len(before) >= 3
                     and now_n >= min_sources and now_n >= factor * max(1.0, base))
            out.append({"tag": tag, "series": series, "today": now_n, "baseline": base,
                        "spike": spike, "new": new})
        out.sort(key=lambda r: (not r["spike"], -r["today"]))
        return out

    def rhythm(self, key: str = "*", days: int = 28,
               now: float | None = None) -> dict[str, Any]:
        """Records and sources by weekday and hour (UTC), over the last ``days``."""
        now = time.time() if now is None else now
        since = int(now // 3600) - days * 24
        with self.lock:
            rows = self.db.execute(
                "SELECT hour, records, sources FROM hour_counts WHERE key = ? AND hour >= ?",
                (key, since)).fetchall()
        records = [[0] * 24 for _ in range(7)]
        sources = [[0] * 24 for _ in range(7)]
        covered: set[int] = set()
        for hour, n, srcs in rows:
            t = hour * 3600
            weekday = time.gmtime(t).tm_wday  # Monday = 0
            records[weekday][hour % 24] += n
            sources[weekday][hour % 24] += srcs
            covered.add(hour // 24)
        return {"key": key, "records": records, "sources": sources, "days": len(covered),
                "total": sum(map(sum, records))}

    def pattern_history(self, pid: str) -> dict[str, Any]:
        with self.lock:
            rows = self.db.execute(
                "SELECT day, sources, records FROM pattern_days WHERE id = ? ORDER BY day",
                (pid,)).fetchall()
            seen = self.db.execute("SELECT first, last FROM patterns_seen WHERE id = ?",
                                   (pid,)).fetchone()
        return {"days": [{"day": d * DAY, "sources": s, "records": r} for d, s, r in rows],
                "first_seen": seen[0] if seen else self.first_seen.get(pid),
                "since": (self.started_day or 0) * DAY}

    def network_history(self, asn: int | None = None, prefix24: str | None = None) -> list[dict]:
        """Sources and records per day of an AS, or of an IPv4 /24 given as "a.b.c"."""
        if asn is not None:
            where, arg = "asn = ?", asn
        elif prefix24 is not None:
            where, arg = "ip LIKE ?", prefix24 + ".%"
        else:
            return []
        with self.lock:
            rows = self.db.execute(
                f"SELECT day, count(*), sum(n) FROM source_days WHERE {where} "  # noqa: S608
                "GROUP BY day ORDER BY day", (arg,)).fetchall()
        return [{"day": d * DAY, "sources": s, "n": n} for d, s, n in rows]

    def source_days(self, ips: list[str]) -> dict[str, int]:
        """On how many days each source was seen."""
        out: dict[str, int] = {}
        with self.lock:
            for i in range(0, len(ips), 500):
                chunk = ips[i:i + 500]
                marks = ",".join("?" * len(chunk))
                for ip, n in self.db.execute(
                        f"SELECT ip, count(*) FROM source_days WHERE ip IN ({marks}) "  # noqa: S608
                        "GROUP BY ip", chunk):
                    out[ip] = n
        return out

    def changes(self, day: int, baseline_days: int = 7, limit: int = 25) -> dict[str, Any]:
        """What was different on ``day`` from the day before, and from the days before that.

        Counts come from the memory written to disk (once a minute), so the current day is
        partial: compare it with care, or pick a finished day.
        """
        lo = day - baseline_days
        with self.lock:
            rows = self.db.execute(
                "SELECT ip, day, n, ports, cc, asn, org FROM source_days "
                "WHERE day BETWEEN ? AND ?", (lo, day)).fetchall()
            prows = self.db.execute(
                "SELECT id, day, sources, records FROM pattern_days WHERE day BETWEEN ? AND ?",
                (day - 1, day)).fetchall()
            seen = self.db.execute(
                "SELECT id, kind, label, first FROM patterns_seen WHERE last >= ?",
                ((day - 1) * DAY,)).fetchall()
        prev = day - 1
        totals = {day: [0, 0], prev: [0, 0]}
        port_sources: dict[int, Counter] = {day: Counter(), prev: Counter()}
        port_before: set[int] = set()
        cc: dict[int, Counter] = {day: Counter(), prev: Counter()}
        asn: dict[int, Counter] = {day: Counter(), prev: Counter()}
        org: dict[int, str] = {}
        ips_on: dict[int, set] = {day: set(), prev: set()}
        ips_before: set[str] = set()
        for ip, d, n, ports, country, as_number, as_org in rows:
            port_list = [int(p) for p in json.loads(ports or "{}")]
            if d in totals:
                totals[d][0] += 1
                totals[d][1] += n
                port_sources[d].update(port_list)
                ips_on[d].add(ip)
                if country:
                    cc[d][country] += 1
                if as_number:
                    asn[d][as_number] += 1
                    org[as_number] = as_org or ""
            if d < day:
                ips_before.add(ip)
                if d < prev:
                    port_before.update(port_list)

        def moves(counts: dict[int, Counter], name=lambda k: k) -> dict[str, list]:
            keys = set(counts[day]) | set(counts[prev])
            deltas = [(k, counts[day][k], counts[prev][k]) for k in keys]
            up = sorted((x for x in deltas if x[1] > x[2]), key=lambda x: (x[2] - x[1], x[0]))
            down = sorted((x for x in deltas if x[1] < x[2]), key=lambda x: (x[1] - x[2], x[0]))
            return {"up": [[name(k), a, b] for k, a, b in up[:limit]],
                    "down": [[name(k), a, b] for k, a, b in down[:limit]]}

        new_ports = sorted(((p, n) for p, n in port_sources[day].items()
                            if n >= 2 and p not in port_before and p not in port_sources[prev]),
                           key=lambda x: -x[1])[:limit]
        pattern_rows: dict[str, dict[int, tuple[int, int]]] = {}
        for pid, d, srcs, records in prows:
            pattern_rows.setdefault(pid, {})[d] = (srcs, records)
        info = {pid: (kind, label, first) for pid, kind, label, first in seen}
        new_patterns, pattern_moves = [], []
        for pid, by_day in pattern_rows.items():
            if pid not in info:
                continue
            kind, label, first = info[pid]
            today, before = by_day.get(day, (0, 0)), by_day.get(prev, (0, 0))
            row = {"id": pid, "kind": kind, "label": label, "sources": today[0],
                   "before": before[0], "first": first}
            if day * DAY <= first < (day + 1) * DAY and today[0]:
                new_patterns.append(row)
            elif today[0] != before[0]:
                pattern_moves.append(row)
        new_patterns.sort(key=lambda r: -r["sources"])
        pattern_moves.sort(key=lambda r: -abs(r["sources"] - r["before"]))
        returning = ips_on[day] - ips_on[prev]
        return {
            "day": day * DAY, "previous": prev * DAY, "baseline_days": baseline_days,
            "since": (self.started_day or day) * DAY,
            "sources": [totals[day][0], totals[prev][0]],
            "records": [totals[day][1], totals[prev][1]],
            "new_sources": len(ips_on[day] - ips_before),
            "returning_sources": len(returning & ips_before),
            "gone_sources": len(ips_on[prev] - ips_on[day]),
            "new_ports": [[p, n] for p, n in new_ports],
            "ports": moves(port_sources),
            "countries": moves(cc),
            "networks": moves(asn, lambda k: f"AS{k} {org.get(k, '')}".strip()),
            "new_patterns": new_patterns[:limit],
            "patterns": pattern_moves[:limit],
        }

    def peek(self, ip: str) -> tuple[float | None, int | None]:
        """When a source was first seen and the last day it was seen, before this record."""
        return self.ip_first.get(ip), self.ip_last_day.get(ip)

    @property
    def since(self) -> float | None:
        return self.started_day * DAY if self.started_day is not None else None

    def is_new(self, pid: str, now: float, hours: float) -> bool:
        """First seen in the last ``hours``, and memory goes back further than that."""
        first = self.first_seen.get(pid)
        if first is None or self.started_day is None:
            return False
        return now - first <= hours * 3600 and self.started_day * DAY < first - hours * 3600

    def status(self) -> dict[str, Any]:
        return {"enabled": self.cfg.enabled, "days": self.cfg.days, "max_mb": self.cfg.max_mb,
                "since": (self.started_day or 0) * DAY,
                "mb": round(self.size_bytes() / 1048576, 1)}
