"""Simple, explainable alerts on the stream: no learning beyond a one-hour baseline."""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from typing import Any

from .config import AlertConfig

BUCKET_S = 300
PER_MINUTE = 10  # alerts of one type per minute at most; the rest are counted, not shown
BASELINE_BUCKETS = 12  # one hour of five-minute buckets


class Alerts:
    def __init__(self, cfg: AlertConfig, listed_memory_s: float) -> None:
        self.cfg = cfg
        self.listed_memory_s = listed_memory_s
        self.started = time.time()
        self.listed_seen: dict[str, float] = {}
        self.port_buckets: dict[int, dict[int, int]] = defaultdict(dict)
        self.spiked: set[tuple[int, int]] = set()
        # Who made the current bucket of each port: sources, and records from research scanners.
        self.port_who: dict[int, tuple[int, Counter[str], int]] = {}
        self.spikes_one_source = 0
        # Backscatter in the current five minutes: (type, service) -> sources, victims.
        self.bs_bucket = 0
        self.bs_seen: dict[tuple[str, str], tuple[set[str], Counter[str]]] = {}
        self.bs_alerted: set[tuple[str, str, int]] = set()
        self.data_ports: set[int] = set()
        self.last_prune = 0.0
        self.minute = 0
        self.sent: dict[str, int] = {}
        self.suppressed = 0
        self.quiet_hour = 0
        self.quiet_listed: Counter[str] = Counter()
        self.quiet_sources = 0

    def learn(self, e: dict[str, Any]) -> None:
        """Take in a record from history without raising alerts."""
        t = float(e.get("t", 0))
        if e.get("i"):
            self.listed_seen[e["ip"]] = max(t, self.listed_seen.get(e["ip"], 0.0))
        if e.get("k") in ("payload", "decoy", "session") and "dp" in e:
            self.data_ports.add(e["dp"])

    def observe(self, e: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
        if not self.cfg.enabled:
            return []
        now = time.time() if now is None else now
        t = float(e.get("t", now))
        warm = now - self.started >= self.cfg.warmup_min * 60
        out: list[dict[str, Any]] = []
        ip = e.get("ip", "")
        place = (e.get("g") or {}).get("country") or (e.get("g") or {}).get("cc") or ""

        hour = int(t // 3600)
        if hour != self.quiet_hour:
            if self.quiet_sources and self.cfg.listed_digest:
                lists = ", ".join(f"{name} {n}" for name, n in self.quiet_listed.most_common(4))
                out.append({"type": "listed_digest", "a": e.get("a"),
                            "title": f"{self.quiet_sources} new sources in IoC lists "
                                     f"in the last hour",
                            "detail": f"nothing more than scanning from them · {lists}"})
            self.quiet_hour, self.quiet_listed, self.quiet_sources = hour, Counter(), 0

        if e.get("i"):
            first = ip not in self.listed_seen
            self.listed_seen[ip] = t
            if (first and warm and self.cfg.new_listed_source
                    and int(e.get("iv") or 0) < self.cfg.new_listed_min_level):
                self.quiet_sources += 1
                self.quiet_listed.update(e["i"])
            elif first and warm and self.cfg.new_listed_source:
                out.append({"type": "new_listed_source", "ip": ip, "a": e.get("a"),
                            "title": f"New source in IoC lists: {ip}",
                            "detail": f"{', '.join(e['i'])}{' · ' + place if place else ''}"})

        if e.get("k") in ("payload", "decoy", "session") and "dp" in e:
            port = e["dp"]
            if port not in self.data_ports:
                self.data_ports.add(port)
                if warm and self.cfg.new_data_port:
                    out.append({"type": "new_data_port", "ip": ip, "port": port,
                                "a": e.get("a"),
                                "title": f"First data ever on port {port}",
                                "detail": f"{e.get('k')} from {ip}: {e.get('x') or ''}".strip()})

        bs = e.get("bs") or {}
        if self.cfg.backscatter and warm and bs.get("type") in ("reflection", "spoofed"):
            out += self._backscatter(e, bs, t)

        if self.cfg.port_spike:
            bucket = int(t // BUCKET_S)
            for port in self._ports(e):
                counts = self.port_buckets[port]
                counts[bucket] = counts.get(bucket, 0) + 1
                n = counts[bucket]
                who = self.port_who.get(port)
                if who is None or who[0] != bucket:
                    who = (bucket, Counter(), 0)
                who[1][ip] += 1
                who = (bucket, who[1], who[2] + (1 if e.get("rs") else 0))
                self.port_who[port] = who
                if n < self.cfg.spike_min or (port, bucket) in self.spiked or not warm:
                    continue
                baseline = sum(counts.get(bucket - k, 0)
                               for k in range(1, BASELINE_BUCKETS + 1)) / BASELINE_BUCKETS
                if n >= self.cfg.spike_factor * max(baseline, 1.0):
                    self.spiked.add((port, bucket))
                    top_ip, top_n = who[1].most_common(1)[0]
                    share = self.cfg.spike_one_source_share
                    if share < 1.0 and (top_n >= share * n or who[2] >= share * n):
                        # One scanner's sweep: the record list shows it, an alert would not
                        # say more.
                        self.spikes_one_source += 1
                        continue
                    out.append({"type": "port_spike", "port": port, "a": e.get("a"),
                                "title": f"Spike on port {port}",
                                "detail": f"{n} records in 5 minutes, usually "
                                          f"{baseline:.0f} · {len(who[1])} sources, the "
                                          f"busiest {top_ip} ({round(100 * top_n / n)}%)",
                                "ip": top_ip})
        if now - self.last_prune > 60:
            self._prune(now)
        return self._limit(out, now)

    def _backscatter(self, e: dict[str, Any], bs: dict[str, Any], t: float) -> list[dict]:
        bucket = int(t // BUCKET_S)
        if bucket != self.bs_bucket:
            self.bs_bucket, self.bs_seen = bucket, {}
        key = (str(bs["type"]), str(bs.get("service") or ""))
        sources, victims = self.bs_seen.setdefault(key, (set(), Counter()))
        if len(sources) < 10_000:
            sources.add(e.get("ip", ""))
        if bs.get("victim"):
            victims[str(bs["victim"])] += 1
        hour = int(t // 3600)
        if (*key, hour) in self.bs_alerted:
            return []
        if key[0] == "reflection" and len(sources) >= self.cfg.backscatter_min_sources:
            self.bs_alerted.add((*key, hour))
            return [{"type": "backscatter", "a": e.get("a"),
                     "title": f"Reflection attack on this address: {bs.get('name')} responses",
                     "detail": f"{len(sources)} {bs.get('name')} servers in 5 minutes answered "
                               f"requests nobody here sent. They are reflectors, not the "
                               f"attackers; someone forges this address."}]
        if key[0] == "spoofed" and len(victims) >= self.cfg.backscatter_min_sources:
            self.bs_alerted.add((*key, hour))
            top = ", ".join(v for v, _ in victims.most_common(3))
            return [{"type": "backscatter", "a": e.get("a"),
                     "title": "This address is used as a forged source",
                     "detail": f"errors about {key[1] or 'packets'} 'from' here to "
                               f"{len(victims)} hosts in 5 minutes ({top}…)"}]
        return []

    def _limit(self, out: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
        minute = int(now // 60)
        if minute != self.minute:
            self.minute, self.sent = minute, {}
        kept = []
        for alert in out:
            n = self.sent.get(alert["type"], 0)
            if n < PER_MINUTE:
                kept.append(alert)
            else:
                self.suppressed += 1
            self.sent[alert["type"]] = n + 1
        return kept

    @staticmethod
    def _ports(e: dict[str, Any]) -> list[int]:
        if "dp" in e:
            return [e["dp"]]
        ports = (e.get("d") or {}).get("ports")
        return [p for p in ports[:16] if isinstance(p, int)] if isinstance(ports, list) else []

    def _prune(self, now: float) -> None:
        self.last_prune = now
        oldest = int(now // BUCKET_S) - BASELINE_BUCKETS - 1
        for port in list(self.port_buckets):
            counts = self.port_buckets[port]
            for b in [b for b in counts if b < oldest]:
                del counts[b]
            if not counts:
                del self.port_buckets[port]
        self.spiked = {(p, b) for p, b in self.spiked if b >= oldest}
        current = int(now // BUCKET_S)
        self.port_who = {p: w for p, w in self.port_who.items() if w[0] >= current - 1}
        hour = int(now // 3600)
        self.bs_alerted = {k for k in self.bs_alerted if k[2] >= hour - 1}
        limit = now - self.listed_memory_s
        self.listed_seen = {ip: t for ip, t in self.listed_seen.items() if t >= limit}
