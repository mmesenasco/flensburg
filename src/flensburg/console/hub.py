"""Enriches records, keeps them, raises alerts and fans everything out to connected browsers."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import re
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..protocols import classify as classify_protocol
from . import attack, backscatter, sip
from .alerts import Alerts
from .correlate import Correlator, sweep, tcp_fingerprint
from .dissect import dissect, hops, payload_bytes
from .families import match as families
from .geo import Geo
from .intel import (
    BY_ID,
    client_identity,
    credentials,
    decoy_probe,
    indicators,
    match_exploits,
    payload_text,
    port_mismatch,
    session_probe,
)
from .interest import assess
from .ioc import IocStore
from .malware import identify as malware_identify
from .memory import LongMemory
from .misp import MispSightings
from .networks import CloudRanges, TorExits
from .passwords import targeted
from .repeats import Repeats, count
from .scanners import ResearchScanners
from .store import Store
from .tags import event_tags, intent
from .tracked import TrackedActors
from .vnc import VncCracker
from .warninglists import WarningLists

# Records that belong to a connection (a SYN only knocks).
CONNECTION_KINDS = frozenset({"connect", "payload", "decoy", "session", "tarpit_enter",
                              "tarpit_exit"})
CONNECTION_S = 600
MAX_CONNECTIONS = 50_000
SCAN_PORTS = 500  # distinct ports from one source that mark a wide, full-range sweep
SCAN_COOLDOWN = 3600  # don't re-announce the same source's scan for an hour
# A scanner banner that carries the antenna's own address, not a real password.
PROBE_SHAPED = re.compile(r"HTTP/\d|\bCONNECT \S+:\d|MGLNDD_|\bHost:\s")

QUEUE_MAX = 20_000


# OpenCanary's log types (opencanary/logger.py), by number.
LOGTYPES = {
    1000: "boot", 1001: "message", 1002: "debug", 1003: "error", 1004: "ping",
    1005: "config saved", 1006: "example", 2000: "login attempt", 2001: "auth started",
    3000: "GET", 3001: "login attempt", 3002: "unknown method", 3003: "redirect",
    4000: "connection", 4001: "client version", 4002: "login attempt", 5000: "file open",
    5001: "SYN", 5002: "nmap OS scan", 5003: "nmap NULL scan", 5004: "nmap XMAS scan",
    5005: "nmap FIN scan", 6001: "login attempt", 6002: "connection", 7001: "login attempt",
    8001: "login attempt", 9001: "SQL login attempt", 9002: "Windows login attempt",
    9003: "connection", 10001: "request", 11001: "monlist", 12001: "login attempt",
    13001: "command", 14001: "connection", 15001: "request", 16001: "clone request",
    17001: "command", 18001: "connection", 18002: "keep-alive connection",
    18003: "keep-alive secret", 18004: "keep-alive data", 18005: "data",
    19001: "query response", 20001: "login attempt",
}


def logtype_name(code: Any) -> str:
    try:
        return LOGTYPES.get(int(code), str(code))
    except (TypeError, ValueError):
        return str(code or "")


def short_detail(rec: dict[str, Any]) -> str:
    """A few words that tell records apart in a list: protocol, decoy module, tarpit style."""
    d = rec.get("detail") or {}
    kind = rec.get("kind")
    if kind == "payload":
        proto = d.get("protocol", "")
        extra = d.get("path") or d.get("sni") or d.get("banner") or d.get("request") or ""
        return f"{proto} {extra}".strip()[:120]
    if kind == "decoy":
        return f"{d.get('module', '')} {logtype_name(d.get('logtype'))}".strip()[:120]
    if kind == "session":
        cmds = d.get("commands") or []
        state = "shell" if d.get("logged_in") else "login refused"
        return f"{state} · {len(cmds)} cmds{' · ' + str(cmds[-1])[:80] if cmds else ''}"[:120]
    if kind in ("tarpit_enter", "tarpit_exit"):
        held = f" {d.get('duration_s')}s" if "duration_s" in d else ""
        return f"{d.get('style', '')}{held}"
    if kind == "udp":
        bs = backscatter.classify("udp", rec.get("src_port"), rec.get("dst_port"), d)
        if bs and bs["type"] == "reflection":
            return f"{bs['service']} response (backscatter) · {d.get('length', '?')} bytes"
        return f"{bs['name'] if bs else 'udp'} · {d.get('length', '?')} bytes"[:120]
    if kind == "icmp":
        q = d.get("quoted")
        name = d.get("name") or f"type {d.get('type')}"
        if isinstance(q, dict):
            port = f":{q['dst_port']}" if q.get("dst_port") else ""
            return f"{name} about {q.get('proto', '')} to {q.get('dst')}{port} (backscatter)"[:120]
        return str(name)
    if kind == "summary":
        counts = d.get("counts") or {}
        return " ".join(f"{k}:{v}" for k, v in sorted(counts.items()))[:120]
    return ""


def reclassified(detail: dict[str, Any], port: Any) -> dict[str, Any]:
    """An "unknown" payload read again with the protocols this console knows."""
    data = payload_bytes(detail)
    if not data:
        return detail
    protocol, fields = classify_protocol(data, port if isinstance(port, int) else None)
    if protocol in ("unknown", "empty"):
        return detail
    return {**detail, "protocol": protocol, **fields}


# What a record is, in one word, for the map's arcs and the day's totals (most telling first).
CATEGORIES = ("exploit", "shell", "login", "probe", "tarpit", "backscatter", "research", "scan")


def category(e: dict[str, Any]) -> str:
    kind = e.get("k")
    if kind == "session" and (e.get("d") or {}).get("commands"):
        return "shell"
    if any(t.startswith("family:") for t, _ in e.get("fm") or ()) or any(
            BY_ID.get(s) is not None and BY_ID[s].kind == "exploit" for s in e.get("ex") or ()):
        return "exploit"
    if e.get("cr") or kind == "session":
        return "login"
    if kind in ("payload", "decoy") or e.get("ex"):
        return "probe"
    if kind in ("tarpit_enter", "tarpit_exit"):
        return "tarpit"
    if (e.get("bs") or {}).get("type") in ("reflection", "spoofed"):
        return "backscatter"
    if e.get("rs"):
        return "research"
    return "scan"


# Groups of the research-scanner collection that name no organisation: the network's owner
# says more ("modat" rather than "scanners").
GENERIC_SCANNER_GROUPS = frozenset({"scanners", "misc", "other", "others", "unknown",
                                    "generic", "unsorted"})
ORG_SUFFIX = re.compile(r"[^a-z0-9]+")


def scanner_name(group: str, geo: dict[str, Any] | None) -> str:
    if group.lower() not in GENERIC_SCANNER_GROUPS:
        return group
    org = str((geo or {}).get("org") or "")
    words = [w for w in ORG_SUFFIX.split(org.lower()) if w]
    return words[0] if words else "unnamed scanner"


def epoch(ts: Any, default: float) -> float:
    if isinstance(ts, str):
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return default


def decoy_time(value: Any) -> float | None:
    """The UTC time OpenCanary writes in its log, which carries no time zone."""
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).timestamp()


@dataclass(eq=False)
class Subscriber:
    # Items are ("batch" | "alert", line).
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(QUEUE_MAX))
    dropped: int = 0


class Hub:
    def __init__(self, geo: Geo, ioc: IocStore, buffer: int,
                 research: ResearchScanners | None = None, store: Store | None = None,
                 alerts: Alerts | None = None, alerts_keep: int = 500,
                 correlator: Correlator | None = None,
                 memory: LongMemory | None = None, cloud: CloudRanges | None = None,
                 tor: TorExits | None = None,
                 warninglists: WarningLists | None = None) -> None:
        self.geo = geo
        self.ioc = ioc
        self.research = research
        self.store = store
        self.alerting = alerts
        self.correlator = correlator
        self.memory = memory
        self.cloud = cloud
        self.tor = tor
        self.warninglists = warninglists
        self.misp: MispSightings | None = None
        self.tracked: TrackedActors | None = None
        # Strings that would only appear in a password made for one of our antennas (their
        # names, addresses, host names); filled in by the console now and then.
        self.cred_tokens: list[str] = []
        self.kev: Any = None  # the CISA catalogue, set by the app
        self.targeted_seen: set[tuple[str, str]] = set()
        self.tarpit_visits: dict[str, list[float]] = {}
        self.today_day = -1
        self.today: dict[str, int] = dict.fromkeys(CATEGORIES, 0)  # records per category, UTC day
        self.connections: OrderedDict[tuple, float] = OrderedDict()
        self.scanning: dict[str, float] = {}  # ip -> when a full-scan event was last emitted
        self.vnc = VncCracker()
        # Set by the app when a wordlist is configured: a queue of (ip, challenge, response)
        # whose built-in crack missed, for the background wordlist worker.
        self.vnc_queue: Any = None
        self.vnc_dict_cap = 0
        self.vnc_dict_tries: dict[tuple[str, int], int] = {}
        self.vnc_tries: dict[tuple[str, int], int] = {}
        self.practice: Any = None  # set by the app
        self.watchlist: Any = None  # watch.Watchlist, set by the app
        self.on_critical: Any = None  # called with each critical alert (webhooks)
        self.buffer: deque[str] = deque(maxlen=buffer)
        self.repeats = Repeats(store.cfg.repeat_keep if store is not None else 0)
        self.alerts: deque[str] = deque(maxlen=alerts_keep)
        self.subscribers: set[Subscriber] = set()
        self.ids = itertools.count(1)
        self.total = 0
        self.gaps: dict[str, int] = {}
        self.restoring = (0, 0)  # records of the history read so far, and how many there are

    def progress(self) -> int:
        """How much of the history ``restore`` has read, in percent."""
        done, total = self.restoring
        return min(99, 100 * done // total) if total else 0

    def restore(self) -> None:
        """Reload recent records and alerts from the store, and continue the numbering."""
        if self.store is None:
            return
        self.ids = itertools.count(self.store.last_id() + 1)
        for line in self.store.recent(self.buffer.maxlen or 0):
            self.buffer.append(line)
        if self.store.cfg.enabled:
            # Rebuild from the history what the alerts and the correlation know, so a restart
            # does not raise the same alerts again or forget the patterns, and the per-source
            # hourly counters (the tarpit "N times this hour") and the connection de-duplication
            # keep going instead of starting from zero.
            now = time.time()
            self.today_day = int(now // 86400)
            self.today = dict.fromkeys(CATEGORIES, 0)
            tarpit: dict[str, list[float]] = {}
            read, total = 0, self.store.count()
            for batch in self.store.since(now - self.store.cfg.hours * 3600):
                self.restoring = (read, total)
                read += len(batch)
                for line in batch:
                    e = json.loads(line)
                    if e.get("k") == "sensor":
                        continue  # a marker (e.g. a restart), not a record to replay
                    t = float(e.get("t", 0))
                    if int(t // 86400) == self.today_day:
                        cat = e.get("ct") or category(e)
                        self.today[cat] = self.today.get(cat, 0) + count(e)
                    self.repeats.learn(e)
                    if self.alerting is not None:
                        self.alerting.learn(e)
                    if self.correlator is not None:
                        self.correlator.replay(e, now)
                    kind = e.get("k")
                    if kind == "tarpit_enter" and (ip := e.get("ip")) and t > now - 3600:
                        tarpit.setdefault(ip, []).append(t)
                    if kind in CONNECTION_KINDS and "sp" in e and t > now - CONNECTION_S:
                        key = (e.get("a"), e.get("ip"), e.get("sp"), e.get("dp"))
                        self.connections[key] = t
                        self.connections.move_to_end(key)
            self.tarpit_visits = {ip: ts[-50:] for ip, ts in tarpit.items()}
            while len(self.connections) > MAX_CONNECTIONS:
                self.connections.popitem(last=False)
        for line in self.store.alerts(self.alerts.maxlen or 0):
            self.alerts.append(line)
        self.mark("restart")

    def mark(self, event: str, *, text: str | None = None, ip: str | None = None,
             t: float | None = None, geo: dict[str, Any] | None = None,
             **detail: Any) -> None:
        """Put a marker into the record stream — a restart, or a 'wide scan in progress' — so a
        discontinuity or a wide sweep shows up on its own instead of only inside the totals."""
        now = time.time() if t is None else t
        marker: dict[str, Any] = {
            "id": next(self.ids), "t": round(now, 3), "k": "sensor", "sys": 1,
            "x": text or f"sensor {event}", "ct": "sensor", "d": {"event": event, **detail},
        }
        if ip:
            marker["ip"] = ip
        if geo:
            marker["g"] = geo
        line = json.dumps(marker, separators=(",", ":"), ensure_ascii=False)
        self.buffer.append(line)
        if self.store is not None:
            self.store.add(marker["id"], marker["t"], line, ip)
        self._send("batch", line)

    def _maybe_scan_event(self, ip: str, src: Any) -> None:
        """Announce a wide, full-range sweep once: when a source has touched many distinct
        ports, emit a dedicated 'wide scan in progress' marker with the port count, rate and
        order, rather than leaving it only inside the summary and a truncated port list."""
        n = len(src.ports) + src.ports_other
        now = time.time()
        if n < SCAN_PORTS or now - self.scanning.get(ip, 0.0) < SCAN_COOLDOWN:
            return
        if len(self.scanning) > 20_000:
            self.scanning = {k: v for k, v in self.scanning.items() if v > now - SCAN_COOLDOWN}
        self.scanning[ip] = now
        span = max(1.0, src.last - src.first)
        per_hour = n / span * 3600
        pace = f"~{per_hour / 3600:.1f} ports/s" if per_hour >= 3600 else f"~{per_hour:.0f} ports/h"
        coverage = 100 * n / 65535
        order = sweep(list(src.sequence)) or "random order"
        self.mark("scan", ip=ip, ports=n, t=src.last, geo=self.geo.lookup(ip),
                  seconds=round(span), ports_per_hour=round(per_hour),
                  coverage_pct=round(coverage, 1), order=order,
                  text=f"{'full' if coverage >= 90 else 'wide'} scan in progress from {ip}: "
                       f"{n:,} ports ({coverage:.1f}% of all), {pace}, {order}")

    def enrich(self, antenna: str, rec: dict[str, Any]) -> dict[str, Any]:
        ip = str(rec.get("src_ip", ""))
        now = time.time()
        event: dict[str, Any] = {
            "id": next(self.ids),
            "a": antenna,
            "seq": rec.get("seq"),
            "ts": rec.get("ts"),
            "t": round(epoch(rec.get("ts"), now), 3),
            "k": rec.get("kind"),
            "ip": ip,
            "p": rec.get("proto"),
            "x": short_detail(rec),
            "d": rec.get("detail") or {},
        }
        if event["k"] == "decoy":
            # The antenna reads the decoys' log a moment after they write it: what counts is when
            # the client did it.
            done = decoy_time(event["d"].get("decoy_time"))
            if done is not None and 0 <= event["t"] - done < 3600:
                event["t"] = round(done, 3)
        if "src_port" in rec:
            event["sp"] = rec["src_port"]
        if "dst_port" in rec:
            event["dp"] = rec["dst_port"]
        if event["k"] in CONNECTION_KINDS and "sp" in event and self._repeat(event):
            event["rep"] = 1
        if event["k"] == "payload" and event["d"].get("protocol") in ("unknown", "tpkt"):
            # An older antenna may not know a protocol this console does.
            event["d"] = reclassified(event["d"], event.get("dp"))
            event["x"] = short_detail({**rec, "detail": event["d"]})
        if event["k"] in ("payload", "decoy", "session"):
            ind = indicators(event["d"])
            if ind:
                event["ix"] = ind
            if event["k"] == "session":
                text = "\n".join(str(c) for c in event["d"].get("commands") or ())
            else:
                text = payload_text(event["d"]) or ""
            fm = families(text) if text else []
            if event["k"] == "payload":
                mw = malware_identify(event["d"])
                if mw is not None:
                    event["ml"] = mw  # "mw" is the warninglists match
                    fm = [(f"family:{mw['family']}", mw["detail"]), *fm]
            if fm:
                seen_fm = set()
                event["fm"] = [[t, ev] for t, ev in fm if not (t in seen_fm or seen_fm.add(t))]
            sigs = match_exploits(event["d"], event.get("dp"))
            if event["k"] == "payload":
                mm = port_mismatch(event["d"], event.get("dp"))
                if mm:
                    event["mm"] = mm
                    proto = mm.split("@")[0]
                    sig = BY_ID.get(f"wrong-port-{proto}") or BY_ID["wrong-port-other"]
                    sigs = [*sigs, sig]
                ci = client_identity("payload", event["d"])
                if ci:
                    event["ci"] = ci
            if event["k"] == "session":
                probe = session_probe(event["d"])
                if probe and probe in BY_ID:
                    sigs = [*sigs, BY_ID[probe]]
                ci = client_identity("session", event["d"])
                if ci:
                    event["ci"] = ci
            if event["k"] == "decoy":
                probe = decoy_probe(event["d"])
                if probe and probe in BY_ID:
                    sigs = [*sigs, BY_ID[probe]]
                ci = client_identity("decoy", event["d"])
                if ci:
                    event["ci"] = ci
            if sigs:
                event["ex"] = [sig.id for sig in sigs]
            creds = credentials(event["k"], event["d"])
            if creds and event["k"] == "decoy" and event["d"].get("module") == "vnc":
                self._vnc_password(event, creds)
            for _service, _user, password in creds:
                if _service != "vnc":
                    self.vnc.learn(password)
            dx = dissect(event["d"], event.get("dp")) if event["k"] == "payload" else None
            if dx:
                cookie = dx.pop("cookie", None)
                if cookie:  # a hint of the client, as from the RDP decoy: not a login
                    event["ci"] = [*event.get("ci", []), ["rdp", f"cookie {cookie[:40]}"]]
                user = dx.pop("user", None)
                password = dx.pop("password", None)
                dx.pop("attack", None)
                if user is not None or password is not None:
                    creds = [*creds, [dx["id"], user, password]][:5]
                event["dx"] = dx
            if creds:
                event["cr"] = creds
        elif event["k"] == "tarpit_exit" and event["d"].get("data_b64"):
            dx = dissect(event["d"], event.get("dp"))
            if dx:
                event["dx"] = dx
        elif event["k"] == "syn":
            hop = hops(event["d"].get("ttl"))
            if hop:
                event["hop"] = hop[1]
        elif event["k"] in ("udp", "icmp"):
            bs = backscatter.classify(event["k"], event.get("sp"), event.get("dp"), event["d"])
            if bs:
                if bs.get("type") == "spoofed" and self._reply_rejected(ip):
                    bs["ours"] = True
                event["bs"] = bs
        if event["k"] == "udp" or event["d"].get("protocol") == "sip":
            call = sip.parse(payload_bytes(event["d"]) or b"")
            if call is not None:
                event["dx"] = sip.dissection(call, ip)
                event["x"] = self._sip_text(event, call)
                ci = sip.identity(call)
                if ci:
                    event["ci"] = [*event.get("ci", []), *ci]
                sid = f"sip-{call['method'].lower()}"
                if sid in BY_ID and sid not in event.get("ex", ()):
                    event["ex"] = [*event.get("ex", []), sid]
        dx = event.get("dx") or {}
        if dx.get("ident"):
            ci = event.setdefault("ci", [])
            ci.append(["ssh", dx["ident"]])
            if dx.get("hassh"):
                ci.append(["ssh", f"HASSH {dx['hassh']}"])
        if not ip:
            return event
        geo = self.geo.lookup(ip)
        if geo:
            event["g"] = geo
        hits, score = self.ioc.lookup(ip)
        if hits:
            event["i"] = hits
        if score is not None:
            event["sc"] = score
        if self.research is not None:
            org = self.research.match(ip)
            if org:
                event["rs"] = scanner_name(org, geo)
        if self.cloud is not None:
            cloud = self.cloud.match(ip)
            if cloud:
                event["cl"] = cloud
        if self.tor is not None and self.tor.match(ip):
            event["tor"] = 1
        if self.warninglists is not None:
            mw = self.warninglists.match(ip)
            if mw:
                event["mw"] = mw  # not "wl", which marks a watched address
                if "scanner" in mw and not event.get("rs"):
                    event["rs"] = mw["scanner"]
        tcp = tcp_fingerprint(event["d"]) if event["k"] == "syn" else None
        tags = event_tags(event, tcp[1] if tcp else None)
        if event.get("rs") and "sc" in event and not any(intent(t) == "malicious" for t in tags):
            # Lists such as ipsum name declared scanners for the volume of their scanning, so
            # the count says nothing new about one that only scans: kept, but not as a score.
            event["sl"] = event.pop("sc")
        if tags:
            event["tg"] = tags
            att = attack.techniques(tags)
            if att:
                event["att"] = att
        return event

    @staticmethod
    def _sip_text(event: dict[str, Any], call: dict[str, Any]) -> str:
        parts = [f"SIP {call['method']} {call['uri']}", call.get("user_agent") or ""]
        if event["d"].get("length"):
            parts.append(f"{event['d']['length']} bytes")
        return " · ".join(p for p in parts if p)[:120]

    def publish(self, antenna: str, rec: dict[str, Any]) -> None:
        event = self.enrich(antenna, rec)
        watched = self.watchlist.observe(event) if self.watchlist is not None else None
        joined: list[tuple[str, str, str]] = []
        first_seen = last_day = since = None
        new_patterns: list[tuple[str, str]] = []
        groups: list[tuple[str, int]] = []
        repeat = False
        if self.correlator is not None:
            joined = self.correlator.observe(event)
            ip = event.get("ip")
            src = self.correlator.sources.get(ip) if ip else None
            if event["k"] == "session" and src is not None:
                # An identical shell session we have already had from this source: the same
                # dropper, commands or check marker seen before. Worth a look once, not 392 times.
                repeat = any(src.pattern_hits.get(pid, 0) > 1 for pid, kind, _ in joined
                             if kind in ("dropper", "commands", "marker"))
            if src is not None and event["k"] == "syn":
                event["np"] = len(src.ports) + src.ports_other
                self._maybe_scan_event(ip, src)
            if src is not None and len(src.protocols) >= 3:
                tg = event.setdefault("tg", [])
                if "probe:multi-protocol" not in tg:
                    tg.append("probe:multi-protocol")
            for pid, kind, _ in joined:
                p = self.correlator.patterns.get(pid)
                if p is not None and not (kind == "tls" and event.get("dx", {}).get("ja4_common")):
                    groups.append((kind, len(p.members)))
            if self.memory is not None:
                if ip:
                    first_seen, last_day = self.memory.peek(ip)
                since = self.memory.since
                new_patterns = [(pid, kind) for pid, kind, _ in joined
                                if pid not in self.memory.first_seen
                                and not (kind in ("commands", "variant")
                                         and self.correlator.familiar(event))]
        actor_alerts = self.tracked.observe(event, joined) if self.tracked is not None else []
        hit = bool(self.cred_tokens and event.get("cr") and self._targeted(event))
        visits = self._tarpit_visit(event) if event["k"] == "tarpit_enter" else 0
        lvl, why = assess(event, first_seen=first_seen, last_day=last_day, memory_since=since,
                          new_patterns=new_patterns, groups=groups, kev=self.kev, targeted=hit,
                          tarpit_visits=visits, repeat=repeat)
        if event.get("ac"):
            # A tracked actor: always worth a dot, two for a new address of it.
            lvl = max(lvl, 2 if event.get("acn") else 1)
            why = [f"actor:{'new' if event.get('acn') else 'known'}", *why]
        if event.get("wl"):
            lvl, why = 3, ["watched", *why]
        event["ct"] = cat = category(event)
        day = int(event["t"] // 86400)
        if day != self.today_day:
            self.today_day, self.today = day, dict.fromkeys(CATEGORIES, 0)
        self.today[cat] += 1
        if lvl:
            event["iv"] = lvl
        if why:
            event["why"] = why
        if self.correlator is not None and self.memory is not None:
            # Last, because the long-term counts are broken down by category and level.
            self.memory.observe(event, joined)
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        self.total += 1
        self.buffer.append(line)
        if self.store is not None:
            rolled = self.repeats.roll(event) if self.store.cfg.enabled else None
            if rolled is None:
                self.store.add(event["id"], event["t"], line, event.get("ip") or None)
            else:
                # The same record again and again: one row an hour stands for all of them.
                self.store.put_rolled(rolled)
            if isinstance(event.get("seq"), int):
                self.store.cursor(antenna, event["seq"])
        self._send("batch", line)
        if watched is not None:
            self.raise_alert(watched, event["t"])
        for alert in actor_alerts:
            self.raise_alert(alert, event["t"])
        if self.practice is not None:
            self.practice.observe(event, last_day=last_day)
        if self.alerting is not None:
            for alert in self.alerting.observe(event):
                self.raise_alert(alert, event["t"])
        if self.misp is not None:
            self.misp.observe(event)

    VNC_TRIES_PER_HOUR = 30

    def _vnc_password(self, event: dict[str, Any], creds: list) -> None:
        """Recover a VNC password from the challenge and the response, if a bot used it
        elsewhere or it is a usual one; a few tries per source an hour keep it cheap."""
        if creds[0][2] is not None:
            return
        logdata = {str(k).upper(): v for k, v in (event["d"].get("logdata") or {}).items()}
        challenge = logdata.get("VNC SERVER CHALLENGE")
        response = logdata.get("VNC CLIENT RESPONSE")
        if not isinstance(challenge, str) or not isinstance(response, str):
            return
        hour = int(event["t"] // 3600)
        key = (event["ip"], hour)
        tries = self.vnc_tries.get(key, 0)
        if tries >= self.VNC_TRIES_PER_HOUR:
            return
        self.vnc_tries[key] = tries + 1
        if len(self.vnc_tries) > 20_000:
            self.vnc_tries = {k: v for k, v in self.vnc_tries.items() if k[1] >= hour - 1}
        found = self.vnc.crack(challenge, response)
        if found is not None:
            creds[0][2] = found
            event.setdefault("vp", 1)  # the password was recovered, not logged
            return
        # The built-in candidates missed: hand the pair to the background wordlist worker,
        # a few per source an hour, if a wordlist is loaded.
        if self.vnc_queue is not None and self.vnc.dictionary and self.vnc_dict_cap:
            dkey = (event["ip"], hour)
            n = self.vnc_dict_tries.get(dkey, 0)
            if n < self.vnc_dict_cap:
                self.vnc_dict_tries[dkey] = n + 1
                if len(self.vnc_dict_tries) > 20_000:
                    self.vnc_dict_tries = {k: v for k, v in self.vnc_dict_tries.items()
                                           if k[1] >= hour - 1}
                # A full queue just drops the attempt.
                with contextlib.suppress(asyncio.QueueFull):
                    self.vnc_queue.put_nowait((event["ip"], challenge, response, event["t"]))

    def _repeat(self, event: dict[str, Any]) -> bool:
        """Whether an earlier record already stood for this connection (same antenna, source
        address and port, destination port, within a few minutes): decoys write a line for each
        step of a login, and a tarpit a line when the client comes and when it goes."""
        key = (event["a"], event["ip"], event["sp"], event.get("dp"))
        t = float(event["t"])
        seen = self.connections.get(key)
        self.connections[key] = t
        self.connections.move_to_end(key)
        while len(self.connections) > MAX_CONNECTIONS:
            self.connections.popitem(last=False)
        return seen is not None and t - seen < CONNECTION_S

    # Inbound traffic kinds: a source that sent us any of these is scanning or connecting to us.
    _INBOUND_KINDS = ("syn", "connect", "payload", "session", "tarpit_enter", "decoy")

    def _reply_rejected(self, ip: str) -> bool:
        """Whether an ICMP 'spoofed source' from this host is really our own reply being
        rejected. When the host that sent the ICMP is itself scanning or connecting to us, the
        packet it quotes 'from us to it' is our answer to its traffic (a SYN-ACK a firewall on
        its side refused), not our address forged toward a third party — so it is not spoofing."""
        if not ip or self.correlator is None:
            return False
        s = self.correlator.sources.get(ip)
        return s is not None and any(s.kinds.get(k) for k in self._INBOUND_KINDS)

    def _tarpit_visit(self, event: dict[str, Any]) -> int:
        """How many times this source came into a tarpit in the last hour, this time included."""
        ip, t = event.get("ip") or "", float(event.get("t") or 0)
        if len(self.tarpit_visits) > 20_000:
            self.tarpit_visits = {k: v for k, v in self.tarpit_visits.items() if v[-1] > t - 3600}
        times = [x for x in self.tarpit_visits.get(ip, ()) if x > t - 3600][-50:]
        times.append(t)
        self.tarpit_visits[ip] = times
        return len(times)

    def _targeted(self, event: dict[str, Any]) -> bool:
        found = False
        for _service, user, password in event["cr"]:
            if not password:
                continue
            # A scanner banner that carries the antenna's own address (an HTTP CONNECT or Host:
            # line, an "MGLNDD_<ip>_<port>" probe) is not a password made for this antenna.
            if PROBE_SHAPED.search(password) or PROBE_SHAPED.search(str(user or "")):
                continue
            token = targeted(password, self.cred_tokens)
            found = found or bool(token)
            key = (event["ip"], password)
            if (token and self.alerting is not None and key not in self.targeted_seen
                    and len(self.targeted_seen) < 10_000):
                self.targeted_seen.add(key)
                self.raise_alert({"type": "targeted_password", "ip": event["ip"],
                                  "title": f"Password made for this antenna from {event['ip']}",
                                  "detail": f"{user or ''} / {password} contains \"{token}\""},
                                 event["t"])
        return found

    def raise_alert(self, alert: dict[str, Any], t: float) -> None:
        alert = {"id": next(self.ids), "t": round(t, 3), **alert}
        line = json.dumps(alert, separators=(",", ":"), ensure_ascii=False)
        self.alerts.append(line)
        if self.store is not None:
            self.store.add_alert(alert["id"], alert["t"], line)
        self._send("alert", line)
        if alert.get("level") == "critical" and self.on_critical is not None:
            self.on_critical(alert)

    def _send(self, kind: str, line: str) -> None:
        for sub in self.subscribers:
            try:
                sub.queue.put_nowait((kind, line))
            except asyncio.QueueFull:
                sub.dropped += 1

    def gap(self, antenna: str, data: str) -> None:
        self.gaps[antenna] = self.gaps.get(antenna, 0) + 1

    def subscribe(self) -> Subscriber:
        sub = Subscriber()
        self.subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        self.subscribers.discard(sub)

    def backlog(self, limit: int) -> list[str]:
        if limit <= 0:
            return []
        return list(self.buffer)[-limit:]
