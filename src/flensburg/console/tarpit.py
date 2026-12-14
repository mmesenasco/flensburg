"""How well the tarpits work: who knocked, who came in, how long they stayed, why they left.

Records are the wrong measure for a tarpit: a scanner leaves one record per port it touches,
while a client held for an hour leaves two. This view counts sources and seconds instead.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from typing import Any

# Upper bounds, in seconds, of the duration buckets.
BUCKETS = ((10, "under 10 s"), (60, "10 s – 1 min"), (600, "1 – 10 min"),
           (3599, "10 – 60 min"), (float("inf"), "an hour or more"))

TARPIT_SQL = (
    "SELECT ip, json_extract(line, '$.k'), json_extract(line, '$.dp'), "
    "json_extract(line, '$.a'), json_extract(line, '$.d.style'), "
    "json_extract(line, '$.d.reason'), json_extract(line, '$.d.duration_s'), "
    "json_extract(line, '$.d.bytes_received'), json_extract(line, '$.g.cc'), "
    "json_extract(line, '$.g.org'), json_extract(line, '$.rs') "
    "FROM events WHERE ts >= ? AND json_extract(line, '$.k') IN ('tarpit_enter', 'tarpit_exit')")

SYN_SQL = (
    "SELECT json_extract(line, '$.dp'), count(DISTINCT ip) FROM events "
    "WHERE ts >= ? AND json_extract(line, '$.k') = 'syn' "
    "AND json_extract(line, '$.dp') IN ({ports}) GROUP BY 1")


def _bucket(seconds: float) -> str:
    return next(label for limit, label in BUCKETS if seconds <= limit)


def analyse(rows: list[tuple], knocked: dict[int, int], window_s: float,
            antennas: dict[str, dict] | None = None, top: int = 25) -> dict[str, Any]:
    """Summarise tarpit records (rows as TARPIT_SQL returns them)."""
    ports: dict[int, dict[str, Any]] = defaultdict(lambda: {
        "style": None, "entered": set(), "enters": 0, "exits": 0, "held_s": 0.0,
        "durations": [], "reasons": Counter(), "talked": 0})
    sources: dict[str, dict[str, Any]] = {}
    buckets: Counter = Counter()
    for ip, kind, port, _antenna, style, reason, duration, received, cc, org, rs in rows:
        if not isinstance(port, int):
            continue
        p = ports[port]
        p["style"] = p["style"] or style
        src = sources.setdefault(ip, {"ip": ip, "held_s": 0.0, "connections": 0, "max_s": 0.0,
                                      "ports": set(), "cc": cc, "org": org, "research": rs})
        src["ports"].add(port)
        if kind == "tarpit_enter":
            p["enters"] += 1
            p["entered"].add(ip)
            src["connections"] += 1
            continue
        p["exits"] += 1
        p["reasons"][reason or "?"] += 1
        if isinstance(received, int | float) and received > 0:
            p["talked"] += 1
        if isinstance(duration, int | float):
            p["held_s"] += duration
            p["durations"].append(float(duration))
            src["held_s"] += duration
            src["max_s"] = max(src["max_s"], float(duration))
            buckets[_bucket(float(duration))] += 1

    out_ports = []
    for port in sorted(set(ports) | set(knocked)):
        p = ports.get(port)
        d = sorted(p["durations"]) if p else []
        out_ports.append({
            "port": port, "style": p["style"] if p else None,
            "knocked": knocked.get(port, 0), "entered": len(p["entered"]) if p else 0,
            "connections": p["enters"] if p else 0, "exits": p["exits"] if p else 0,
            "held_s": round(p["held_s"], 1) if p else 0,
            "median_s": round(statistics.median(d), 1) if d else None,
            "p90_s": round(d[int(0.9 * (len(d) - 1))], 1) if d else None,
            "max_s": round(d[-1], 1) if d else None,
            "reasons": dict(p["reasons"].most_common()) if p else {},
            "talked": p["talked"] if p else 0,
        })
    held = sorted(sources.values(), key=lambda s: -s["held_s"])[:top]
    total_held = sum(p["held_s"] for p in ports.values())
    exits = sum(p["exits"] for p in ports.values())
    return {
        "window_s": window_s,
        "connections": sum(p["enters"] for p in ports.values()),
        "exits": exits,
        "open": max(0, sum(p["enters"] for p in ports.values()) - exits),
        "sources": len(sources),
        "knocked": sum(knocked.values()),
        "held_s": round(total_held, 1),
        "buckets": [[label, buckets.get(label, 0)] for _, label in BUCKETS],
        "ports": out_ports,
        "held": [{**s, "held_s": round(s["held_s"], 1), "max_s": round(s["max_s"], 1),
                  "ports": sorted(s["ports"])} for s in held],
        "antennas": antennas or {},
    }


def antenna_counters(status: dict[str, Any] | None) -> dict[str, Any] | None:
    """The tarpit counters an antenna reports in /v1/status (totals since it started)."""
    if not status:
        return None
    counters = status.get("counters") or {}
    return {"refused_limit": counters.get("tarpit_refused_limit", 0),
            "throttled": counters.get("tarpit_throttled", 0),
            "seconds": counters.get("tarpit_seconds", 0),
            "uptime_s": status.get("uptime_s"), "version": status.get("version")}


def query(db: Any, since: float) -> tuple[list[tuple], dict[int, int]]:
    """Run both queries on a store connection (the caller holds its lock)."""
    rows = db.execute(TARPIT_SQL, (since,)).fetchall()
    ports = sorted({r[2] for r in rows if isinstance(r[2], int)})
    knocked: dict[int, int] = {}
    if ports:
        sql = SYN_SQL.format(ports=",".join(str(int(p)) for p in ports))
        knocked = {int(p): n for p, n in db.execute(sql, (since,)).fetchall()}
    return rows, knocked

