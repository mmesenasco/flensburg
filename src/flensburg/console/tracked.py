"""Tracked actors: actors the operator named, recognised again on the days after.

An actor is saved from its dossier with a name. It keeps:

- **anchors**: what tells it apart, chosen when it is saved: its addresses and networks, and the
  distinctive patterns its addresses share (download server, shell commands or bot variant,
  wordlist opening, TLS or SSH client, HTTP client). Pattern ids are hashes of what was seen,
  so they stay the same across restarts and days;
- **members**: every address attributed to it, with how (``saved`` with the actor, ``manual``,
  or ``auto`` when a new address showed one of its pattern anchors) and through which anchor;
- **days**: records, addresses and new addresses per day, kept as long as the actor exists
  (not limited by ``history.hours``).

A record from a member, from an address in one of its networks, or that joins one of its
pattern anchors is marked with the actor (``ac``: [id, name]). A new address is added on the
spot and flagged as automatic, so that a wrong attribution is easy to see and to remove.

Alerts per actor: ``normal`` (the default) when it comes back after a day of silence or uses a
new address, at most one an hour; ``critical`` the same, as a critical alert (sound,
notification, webhooks); ``off``.

Everything is kept in ``console.db``, next to notes and the watchlist.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS tracked_actors (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, note TEXT NOT NULL DEFAULT '',
    alert TEXT NOT NULL DEFAULT 'normal', created REAL NOT NULL, updated REAL NOT NULL,
    last_seen REAL);
CREATE TABLE IF NOT EXISTS tracked_anchors (
    actor INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL,
    added REAL NOT NULL, PRIMARY KEY (actor, kind, value));
CREATE TABLE IF NOT EXISTS tracked_members (
    actor INTEGER NOT NULL, ip TEXT NOT NULL, first REAL NOT NULL, last REAL NOT NULL,
    n INTEGER NOT NULL, how TEXT NOT NULL, via TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (actor, ip));
CREATE INDEX IF NOT EXISTS tracked_members_ip ON tracked_members (ip);
CREATE TABLE IF NOT EXISTS tracked_days (
    actor INTEGER NOT NULL, day INTEGER NOT NULL, records INTEGER NOT NULL,
    ips INTEGER NOT NULL, new_ips INTEGER NOT NULL, PRIMARY KEY (actor, day));
"""

NAME = re.compile(r"^[\w .:/+#()\-]{1,60}$")
ALERTS = ("normal", "critical", "off")
# Pattern kinds that may anchor an actor: they say who sent something, not only that it was
# sent. TCP fingerprints, port sets, exploits and single logins are shared by strangers.
ANCHOR_KINDS = frozenset({"host", "commands", "variant", "marker", "wordlist", "tls", "http",
                          "client"})
MAX_ACTORS = 500
MAX_ANCHORS = 200
MAX_MEMBERS = 20_000
QUIET_S = 86400  # "came back" after this much silence
ALERT_EVERY_S = 3600
DAY = 86400


class TrackedError(ValueError):
    """A request about tracked actors that cannot be done."""


@dataclass
class Member:
    first: float
    last: float
    n: int
    how: str
    via: str = ""


@dataclass
class Actor:
    id: int
    name: str
    note: str = ""
    alert: str = "normal"
    created: float = 0.0
    updated: float = 0.0
    last_seen: float | None = None
    anchors: dict[tuple[str, str], str] = field(default_factory=dict)  # (kind, value) -> label
    members: dict[str, Member] = field(default_factory=dict)
    days: dict[int, list[int]] = field(default_factory=dict)  # day -> [records, ips, new]
    day_ips: dict[int, set[str]] = field(default_factory=dict)  # today's addresses
    last_alert: float = 0.0
    pending_new: list[str] = field(default_factory=list)


def check_name(name: str) -> str:
    name = " ".join(str(name).split())
    if not NAME.match(name):
        raise TrackedError("names: up to 60 letters, digits, spaces and . : / + # ( ) -")
    return name


class TrackedActors:
    def __init__(self, db: Any, lock: threading.Lock) -> None:
        self.db, self.lock = db, lock
        self.actors: dict[int, Actor] = {}
        self.by_ip: dict[str, int] = {}
        self.by_pattern: dict[str, int] = {}
        self.nets: list[tuple[Any, int]] = []
        self.dirty_members: set[tuple[int, str]] = set()
        self.dirty_days: set[tuple[int, int]] = set()
        self.dirty_actors: set[int] = set()
        with self.lock:
            self.db.executescript(SCHEMA)
        self.load()

    # -- loading and indexes ------------------------------------------------------------------

    def load(self) -> None:
        with self.lock:
            actors = self.db.execute("SELECT id, name, note, alert, created, updated, last_seen "
                                     "FROM tracked_actors").fetchall()
            anchors = self.db.execute("SELECT actor, kind, value, label FROM tracked_anchors"
                                      ).fetchall()
            members = self.db.execute("SELECT actor, ip, first, last, n, how, via "
                                      "FROM tracked_members").fetchall()
            days = self.db.execute("SELECT actor, day, records, ips, new_ips FROM tracked_days"
                                   ).fetchall()
        self.actors = {row[0]: Actor(*row) for row in actors}
        for actor, kind, value, label in anchors:
            if actor in self.actors:
                self.actors[actor].anchors[(kind, value)] = label
        for actor, ip, first, last, n, how, via in members:
            if actor in self.actors:
                self.actors[actor].members[ip] = Member(first, last, n, how, via)
        for actor, day, records, ips, new in days:
            if actor in self.actors:
                self.actors[actor].days[day] = [records, ips, new]
        self.reindex()

    def reindex(self) -> None:
        self.by_ip, self.by_pattern, self.nets = {}, {}, []
        # Older actors win when two claim the same address or pattern.
        for a in sorted(self.actors.values(), key=lambda a: a.id):
            for ip in a.members:
                self.by_ip.setdefault(ip, a.id)
            for (kind, value) in a.anchors:
                if kind == "ip":
                    self.by_ip.setdefault(value, a.id)
                elif kind == "net":
                    try:
                        self.nets.append((ipaddress.ip_network(value, strict=False), a.id))
                    except ValueError:
                        continue
                elif kind == "pattern":
                    self.by_pattern.setdefault(value, a.id)

    def _net(self, ip: str) -> int | None:
        if not self.nets:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, actor in self.nets:
            if addr.version == net.version and addr in net:
                return actor
        return None

    # -- the stream ---------------------------------------------------------------------------

    def observe(self, e: dict[str, Any], joined: list[tuple[str, str, str]]
                ) -> list[dict[str, Any]]:
        """Mark the record with its actor, if any; return the alerts to raise."""
        if not self.actors:
            return []
        ip = str(e.get("ip") or "")
        if not ip:
            return []
        actor_id = self.by_ip.get(ip)
        via = ""
        if actor_id is None:
            actor_id = self._net(ip)
            if actor_id is not None:
                via = "network"
        if actor_id is None:
            for pid, _kind, label in joined:
                if pid in self.by_pattern:
                    actor_id, via = self.by_pattern[pid], label
                    break
        if actor_id is None or actor_id not in self.actors:
            return []
        a = self.actors[actor_id]
        t = float(e.get("t") or time.time())
        e["ac"] = [a.id, a.name]
        alerts: list[dict[str, Any]] = []
        quiet = a.last_seen is not None and t - a.last_seen >= QUIET_S
        gap = t - a.last_seen if a.last_seen is not None else 0.0
        new = ip not in a.members
        if new:
            if len(a.members) >= MAX_MEMBERS:
                return []
            a.members[ip] = Member(t, t, 0, "auto" if via and via != "network" else "network",
                                   via[:160])
            self.by_ip.setdefault(ip, a.id)
            a.pending_new.append(ip)
            e["acn"] = 1  # a new address for this actor
        m = a.members[ip]
        m.n += 1
        m.first, m.last = min(m.first, t), max(m.last, t)
        self.dirty_members.add((a.id, ip))
        day = int(t // DAY)
        row = a.days.setdefault(day, [0, 0, 0])
        seen = a.day_ips.setdefault(day, set())
        if len(a.day_ips) > 2:
            for old in sorted(a.day_ips)[:-2]:
                a.day_ips.pop(old, None)
        row[0] += 1
        if ip not in seen:
            seen.add(ip)
            row[1] += 1
        if new:
            row[2] += 1
        self.dirty_days.add((a.id, day))
        a.last_seen = max(a.last_seen or 0.0, t)
        self.dirty_actors.add(a.id)
        if a.alert == "off" or t - a.last_alert < ALERT_EVERY_S:
            return alerts
        level = {"level": "critical"} if a.alert == "critical" else {}
        if quiet:
            a.last_alert = t
            alerts.append({"type": "actor", "ip": ip, "a": e.get("a"), "actor": a.id, **level,
                           "title": f"{a.name} is back",
                           "detail": f"after {gap / 86400:.1f} days of silence, from {ip}"})
            a.pending_new.clear()
        elif a.pending_new:
            a.last_alert = t
            news, a.pending_new = a.pending_new, []
            alerts.append({"type": "actor", "ip": news[-1], "a": e.get("a"), "actor": a.id,
                           **level,
                           "title": f"{a.name}: {len(news)} new address"
                                    f"{'es' if len(news) > 1 else ''}",
                           "detail": f"{', '.join(news[:5])}{'…' if len(news) > 5 else ''}"
                                     f"{' via ' + m.via if m.via else ''}"})
        return alerts

    def actor_of(self, ip: str) -> tuple[int, str] | None:
        actor_id = self.by_ip.get(ip)
        if actor_id is None:
            actor_id = self._net(ip)
        a = self.actors.get(actor_id) if actor_id is not None else None
        return (a.id, a.name) if a else None

    # -- writing ------------------------------------------------------------------------------

    def collect(self) -> tuple[list, list, list]:
        members = [(aid, ip, m.first, m.last, m.n, m.how, m.via)
                   for aid, ip in self.dirty_members
                   if aid in self.actors and (m := self.actors[aid].members.get(ip))]
        days = [(aid, day, *self.actors[aid].days[day]) for aid, day in self.dirty_days
                if aid in self.actors and day in self.actors[aid].days]
        actors = [(self.actors[aid].last_seen, aid) for aid in self.dirty_actors
                  if aid in self.actors]
        self.dirty_members, self.dirty_days, self.dirty_actors = set(), set(), set()
        return members, days, actors

    def write(self, rows: tuple[list, list, list]) -> None:
        members, days, actors = rows
        if not (members or days or actors):
            return
        with self.lock:
            self.db.execute("BEGIN")
            self.db.executemany("INSERT OR REPLACE INTO tracked_members VALUES (?,?,?,?,?,?,?)",
                                members)
            self.db.executemany("INSERT OR REPLACE INTO tracked_days VALUES (?,?,?,?,?)", days)
            self.db.executemany("UPDATE tracked_actors SET last_seen = ? WHERE id = ?", actors)
            self.db.execute("COMMIT")

    def flush(self) -> None:
        self.write(self.collect())

    # -- editing (on the event loop) ----------------------------------------------------------

    def create(self, name: str, note: str = "", alert: str = "normal",
               ips: list[str] = (), nets: list[str] = (),
               patterns: list[tuple[str, str]] = (),
               first_last: dict[str, tuple[float, float, int]] | None = None) -> Actor:
        name = check_name(name)
        if alert not in ALERTS:
            raise TrackedError("alert is normal, critical or off")
        if len(self.actors) >= MAX_ACTORS:
            raise TrackedError(f"at most {MAX_ACTORS} tracked actors")
        if any(a.name.lower() == name.lower() for a in self.actors.values()):
            raise TrackedError("an actor with this name exists already")
        ips = [self._ip(x) for x in ips][:MAX_MEMBERS]
        nets = [self._cidr(x) for x in nets]
        if not ips and not nets:
            raise TrackedError("an actor needs at least one address or network")
        now = time.time()
        self.flush()
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO tracked_actors (name, note, alert, created, updated) "
                "VALUES (?,?,?,?,?)", (name, note[:2000], alert, now, now))
            aid = int(cur.lastrowid)
        a = Actor(aid, name, note[:2000], alert, now, now)
        self.actors[aid] = a
        for ip in ips:
            known = (first_last or {}).get(ip)
            first, last, n = known or (now, now, 0)
            a.members[ip] = Member(first, last, n, "saved")
            if known:
                a.last_seen = max(a.last_seen or 0.0, last)
        for net in nets:
            a.anchors[("net", net)] = net
        for pid, label in list(patterns)[:MAX_ANCHORS]:
            a.anchors[("pattern", pid)] = label[:200]
        self._save_actor(a)
        self.reindex()
        return a

    def update(self, aid: int, *, name: str | None = None, note: str | None = None,
               alert: str | None = None, add_ips: list[str] = (), remove_ips: list[str] = (),
               add_nets: list[str] = (), remove_anchors: list[tuple[str, str]] = ()) -> Actor:
        a = self.get(aid)
        if name is not None:
            name = check_name(name)
            if any(o.id != aid and o.name.lower() == name.lower() for o in self.actors.values()):
                raise TrackedError("an actor with this name exists already")
            a.name = name
        if note is not None:
            a.note = note[:2000]
        if alert is not None:
            if alert not in ALERTS:
                raise TrackedError("alert is normal, critical or off")
            a.alert = alert
        now = time.time()
        for x in add_ips:
            ip = self._ip(x)
            a.members.setdefault(ip, Member(now, now, 0, "manual"))
        for x in remove_ips:
            a.members.pop(str(x), None)
            a.anchors.pop(("ip", str(x)), None)
        for x in add_nets:
            net = self._cidr(x)
            a.anchors[("net", net)] = net
        for kind, value in remove_anchors:
            a.anchors.pop((str(kind), str(value)), None)
        if not a.members and not any(k in ("net", "pattern") for k, _ in a.anchors):
            raise TrackedError("an actor needs at least one address, network or pattern")
        a.updated = now
        self.flush()
        self._save_actor(a, replace=True)
        self.reindex()
        return a

    def merge(self, aid: int, into: int) -> Actor:
        """Move everything of ``aid`` into ``into`` and delete ``aid``."""
        if aid == into:
            raise TrackedError("an actor cannot be merged into itself")
        a, b = self.get(aid), self.get(into)
        for ip, m in a.members.items():
            old = b.members.get(ip)
            if old is None:
                b.members[ip] = m
            else:
                old.first, old.last, old.n = min(old.first, m.first), max(old.last, m.last), \
                    old.n + m.n
        b.anchors.update({k: v for k, v in a.anchors.items() if k not in b.anchors})
        for day, (records, ips, new) in a.days.items():
            row = b.days.setdefault(day, [0, 0, 0])
            row[0] += records
            row[1] += ips  # an approximation: the same address on both sides counts twice
            row[2] += new
        b.last_seen = max(b.last_seen or 0.0, a.last_seen or 0.0) or None
        b.note = (b.note + ("\n" if b.note and a.note else "") + a.note)[:2000]
        b.updated = time.time()
        self.flush()
        self._save_actor(b, replace=True)
        self.delete(aid)
        return b

    def delete(self, aid: int) -> None:
        self.get(aid)
        self.flush()
        with self.lock:
            self.db.execute("BEGIN")
            for table in ("tracked_anchors", "tracked_members", "tracked_days"):
                self.db.execute(f"DELETE FROM {table} WHERE actor = ?", (aid,))  # noqa: S608
            self.db.execute("DELETE FROM tracked_actors WHERE id = ?", (aid,))
            self.db.execute("COMMIT")
        self.actors.pop(aid, None)
        self.reindex()

    def _save_actor(self, a: Actor, replace: bool = False) -> None:
        with self.lock:
            self.db.execute("BEGIN")
            self.db.execute("UPDATE tracked_actors SET name=?, note=?, alert=?, updated=?, "
                            "last_seen=? WHERE id=?",
                            (a.name, a.note, a.alert, a.updated, a.last_seen, a.id))
            if replace:
                for table in ("tracked_anchors", "tracked_members", "tracked_days"):
                    self.db.execute(f"DELETE FROM {table} WHERE actor = ?",  # noqa: S608
                                    (a.id,))
            self.db.executemany(
                "INSERT OR REPLACE INTO tracked_anchors VALUES (?,?,?,?,?)",
                [(a.id, k, v, label, a.updated) for (k, v), label in a.anchors.items()])
            self.db.executemany(
                "INSERT OR REPLACE INTO tracked_members VALUES (?,?,?,?,?,?,?)",
                [(a.id, ip, m.first, m.last, m.n, m.how, m.via) for ip, m in a.members.items()])
            self.db.executemany(
                "INSERT OR REPLACE INTO tracked_days VALUES (?,?,?,?,?)",
                [(a.id, day, *row) for day, row in a.days.items()])
            self.db.execute("COMMIT")

    @staticmethod
    def _ip(value: str) -> str:
        try:
            return str(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            raise TrackedError(f"not an address: {str(value)[:60]}") from None

    @staticmethod
    def _cidr(value: str) -> str:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            raise TrackedError(f"not a network: {str(value)[:60]}") from None
        if net.prefixlen < (16 if net.version == 4 else 32):
            raise TrackedError("networks up to /16 (IPv4) or /32 (IPv6)")
        return str(net)

    # -- reading ------------------------------------------------------------------------------

    def get(self, aid: int) -> Actor:
        a = self.actors.get(aid)
        if a is None:
            raise KeyError(aid)
        return a

    def summary(self, a: Actor, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        day = int(now // DAY)
        recent = [a.days.get(d, [0, 0, 0]) for d in range(day - 6, day + 1)]
        new_24h = sum(1 for m in a.members.values() if m.how in ("auto", "network")
                      and now - m.first < DAY)
        return {"id": a.id, "name": a.name, "note": a.note, "alert": a.alert,
                "created": a.created, "updated": a.updated, "last_seen": a.last_seen,
                "ips": len(a.members), "anchors": len(a.anchors),
                "auto": sum(1 for m in a.members.values() if m.how in ("auto", "network")),
                "new_24h": new_24h, "days": len(a.days),
                "week": [r[0] for r in recent],
                "today": a.days.get(day, [0, 0, 0])[0]}

    def detail(self, aid: int) -> dict[str, Any]:
        a = self.get(aid)
        members = sorted(a.members.items(), key=lambda kv: -kv[1].last)
        return {**self.summary(a),
                "anchors_list": [{"kind": k, "value": v, "label": label}
                                 for (k, v), label in sorted(a.anchors.items())],
                "members": [{"ip": ip, "first": m.first, "last": m.last, "n": m.n,
                             "how": m.how, "via": m.via} for ip, m in members[:2000]],
                "history": [[d * DAY, *row] for d, row in sorted(a.days.items())]}

    def list(self) -> list[dict[str, Any]]:
        now = time.time()
        rows = [self.summary(a, now) for a in self.actors.values()]
        rows.sort(key=lambda r: -(r["last_seen"] or 0))
        return rows

    def status(self) -> dict[str, Any]:
        return {"actors": len(self.actors), "addresses": len(self.by_ip),
                "patterns": len(self.by_pattern), "networks": len(self.nets)}
