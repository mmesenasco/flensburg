"""Correlation: what each source did, and which sources behave the same.

Everything is kept in memory for ``history.hours`` (and at most ``correlation.max_sources``
sources), fed by every record as it arrives and rebuilt from the history at start. Nothing here
is a verdict: fingerprints and patterns are hints for a person to follow up.

Patterns group sources that share:

- a **TCP fingerprint**: initial TTL, window and TCP options of their SYN packets, which tell a
  crafted scanner packet from an operating system's own connection, and often which tool sent it;
- an **HTTP client**: the header names of their requests, in order and case;
- a **payload**: the same HTTP request, TLS hello, SSH banner or first bytes;
- a **decoy action**: the same OpenCanary module and event, with the user name tried;
- a **port set**: exactly the same set of destination ports.
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import re
import statistics
import time
from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable
from functools import lru_cache
from typing import Any

from . import attack
from .dissect import source_port_habit
from .intel import BY_ID, device_families
from .registry import rir_mismatch
from .shellcluster import ShellClusters
from .tags import describe, drop_generic_actor, verdict

KINDS = ("tcp", "http", "tls", "client", "exploit", "host", "cred", "wordlist", "commands",
         "variant", "marker", "multi", "payload", "decoy", "ports", "dropper")
# What counts as one connection in a source's "connections" total. A tarpit writes an enter and
# an exit for one visit, so only the enter is counted; the exit is left out to avoid counting
# each visit twice.
CONNECTION_KINDS = frozenset({"connect", "payload", "decoy", "session", "tarpit_enter"})
KIND_NAMES = {"tcp": "TCP fingerprint", "http": "HTTP client", "tls": "TLS client (JA4)",
              "client": "Client says",
              "commands": "Shell commands",
              "variant": "Bot variant",
              "marker": "Check marker",
              "multi": "Multi-protocol",
              "exploit": "Known exploit",
              "host": "Points to", "cred": "Credential", "wordlist": "Wordlist opening",
              "payload": "Payload", "decoy": "Decoy action", "ports": "Port set",
              "dropper": "Dropper"}
# Kinds where something never seen before is worth a look, most interesting first.
CURIOUS_KINDS = ("exploit", "host", "commands", "variant", "dropper", "payload", "tls", "http",
                 "wordlist", "decoy")
MAX_CREDS = 64  # distinct username and password pairs kept per source
WORDLIST_OPENING = 3  # the first pairs a source tries, in order, identify its list
MAX_PORTS = 64
MAX_SIGS = 16
MAX_MEMBERS = 20_000
TIMES = 64


def initial_ttl(ttl: int) -> int:
    for start in (32, 64, 128, 255):
        if ttl <= start:
            return start
    return 255


def _crafted_syn(detail: dict[str, Any]) -> bool:
    """Whether a SYN was hand-written by a scanner (no TCP options, or an MSS and nothing else)
    rather than opened by an operating system (which adds window scale, SACK and timestamps)."""
    opts = str(detail.get("tcp_options", ""))
    return not opts or re.fullmatch(r"M\d+", opts) is not None


def tcp_fingerprint(detail: dict[str, Any]) -> tuple[str, str] | None:
    """A stable key and a readable label for the SYN fields, or None."""
    ttl, window = detail.get("ttl"), detail.get("window")
    if not isinstance(ttl, int) or not isinstance(window, int):
        return None
    options = str(detail.get("tcp_options", ""))[:80]
    ttl0 = initial_ttl(ttl)
    # ECN negotiation (ECE+CWR set on the SYN) is a stable trait of the sending stack, so it is
    # part of the fingerprint.
    ecn = "E" in str(detail.get("flags", "")) and "C" in str(detail.get("flags", ""))
    key = f"{ttl0}:{window}:{options or '-'}{':ecn' if ecn else ''}"
    if window == 1024 and not options:
        hint = "masscan-like (window 1024, no options)"
    elif window == 1024 and options == "M1460":
        hint = "nmap SYN scan-like (window 1024, MSS only)"
    elif not options:
        hint = "crafted packet (no TCP options)"
    elif ttl0 == 64:
        hint = "Linux/Unix stack"
    elif ttl0 == 128:
        hint = "Windows stack"
    elif ttl0 == 255:
        hint = "network device stack"
    else:
        hint = "other stack"
    label = f"{hint} · TTL {ttl0} · win {window} · {options or 'no options'}" + (
        " · ECN" if ecn else "")
    return key, label


def _short(value: Any, n: int) -> str:
    return " ".join(str(value).split())[:n]


def payload_signature(kind: str, detail: dict[str, Any]) -> tuple[str, str, str] | None:
    """(pattern kind, key, label) for what a source sent, or None."""
    if kind == "payload":
        proto = str(detail.get("protocol", "unknown"))
        if proto == "http" and detail.get("method"):
            label = f"HTTP {_short(detail.get('method'), 10)} {_short(detail.get('path', ''), 120)}"
            ua = detail.get("user_agent")
            if ua:
                label += f" · {_short(ua, 80)}"
        elif proto == "tls":
            label = (f"TLS hello · SNI {_short(detail.get('sni') or '-', 80)}"
                     f" · ALPN {_short(detail.get('alpn') or '-', 20)}")
        elif proto == "ssh" and detail.get("banner"):
            label = f"SSH {_short(detail.get('banner'), 100)}"
        else:
            text = str(detail.get("text", ""))[:96]
            if not text:
                return None
            label = f"{proto} · {_short(text, 60)}"
            return "payload", proto + ":" + hashlib.blake2b(text.encode()).hexdigest()[:16], label
        return "payload", label, label
    if kind == "decoy":
        module = _short(detail.get("module", ""), 20)
        logtype = detail.get("logtype", "")
        logdata = detail.get("logdata") if isinstance(detail.get("logdata"), dict) else {}
        user = logdata.get("USERNAME") or logdata.get("USER") or ""
        label = f"{module} decoy · event {logtype}"
        if user and user != "[redacted]":
            label += f" · user {_short(user, 40)}"
        return "decoy", label, label
    return None


def http_fingerprint(detail: dict[str, Any]) -> tuple[str, str] | None:
    """Key and label from the header names an HTTP client sent, in order and case.

    Libraries and tools write their headers in a fixed order and case, whatever user agent
    they claim, so this groups clients by what they really are."""
    names = detail.get("headers")
    if not isinstance(names, list) or not names:
        return None
    names = [str(n)[:40] for n in names[:32]]
    version = _short(detail.get("version", ""), 12)
    key = f"{version}|{','.join(names)}"
    hints = []
    if all(n == n.lower() for n in names):
        hints.append("all lower case")
    if "Host" not in names and "host" not in names:
        hints.append("no Host header")
    label = f"{version or 'HTTP'} · {', '.join(names)}"
    if hints:
        label += f" ({'; '.join(hints)})"
    return key, label[:200]


def cred_label(user: str | None, password: str | None, service: str | None = None) -> str:
    """root / admin, with the parts the antenna did not record shown as such. A password alone
    is a service that asks for no user name, such as VNC."""
    if user is None and password is not None:
        what = "VNC password" if service == "vnc" else "password"
        return f"{what}: {password or '(empty)'}"[:120]
    def show(v: str | None) -> str:
        if v is None:
            return "(not recorded)"
        return v if v else "(empty)"
    return f"{show(user)} / {show(password)}"[:120]


_URL = re.compile(r"(?i)\b(?:https?|ftp|tftp)://\S+")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_BYTES = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})+")
_CHECK = re.compile(r"\b(busybox)\s+[A-Z0-9]{3,12}\b")
_NUM = re.compile(r"\b\d{3,}\b")


# Bots send the same few command lines again and again, and a restart reads a day of them at once:
# what is worked out from one line is remembered.
@lru_cache(maxsize=8192)
def normalize_command(cmd: str) -> str:
    """A command with what changes from bot to bot taken out: addresses, URLs, bytes written
    with echo, the made-up applet names of BusyBox checks, long numbers."""
    cmd = _URL.sub("<url>", cmd)
    cmd = _IP.sub("<ip>", cmd)
    cmd = _BYTES.sub("<bytes>", cmd)
    cmd = _CHECK.sub(r"\1 <check>", cmd)
    cmd = _NUM.sub("<n>", cmd)
    return " ".join(cmd.split())[:200]


_DOWNLOAD = re.compile(r"(?i)\b(?:wget|curl|tftp|busybox\s+(?:wget|tftp)|ftpget)\b")
_RUN = re.compile(r"(?:^|[;&|])\s*\./|chmod\b")
_RANDMARK = re.compile(r"\b[A-Za-z]{4,}\b")


def dropper_template(commands: list) -> tuple[str, str] | None:
    """The download-and-run line with everything that rotates taken out — the server, the port,
    the random markers and second-stage names — so every node of one campaign shares a template
    even as it rotates its distribution server. Key and short label, or None if no dropper."""
    for cmd in commands:
        found = _dropper_line(cmd) if isinstance(cmd, str) else None
        if found:
            return found
    return None


@lru_cache(maxsize=8192)
def _dropper_line(cmd: str) -> tuple[str, str] | None:
    if not _DOWNLOAD.search(cmd):
        return None
    if "://" not in cmd and not _IP.search(cmd) and "/" not in cmd:
        return None
    t = normalize_command(cmd)
    t = _MARKER.sub("busybox <m>", t)
    t = _RANDMARK.sub(lambda m: m.group(0) if m.group(0).lower() in _DROPPER_WORDS
                      else "<m>", t)
    t = " ".join(t.split())[:200]
    return t, (t[:120] + ("…" if len(t) > 120 else ""))


# Words that are part of the dropper's shape, not a per-campaign marker, so they stay.
_DROPPER_WORDS = frozenset((
    "wget", "curl", "tftp", "busybox", "ftpget", "chmod", "cat", "cp", "bin", "ls", "sh", "ash",
    "http", "https", "ftp", "echo", "rm", "cd", "tmp", "var", "run", "dev", "mnt", "proc", "self",
    "exe", "the", "and", "for", "usr", "home", "root", "bash", "nc", "mv", "ln", "touch"))


def command_servers(commands: list) -> list[str]:
    """The addresses and URL hosts named in commands, without ports."""
    text = "\n".join(str(c) for c in commands)
    found = {m.group(0).split(":")[0] for m in _IP.finditer(text)}
    found |= {m.group(0).split("/")[2].split(":")[0].lower() for m in _URL.finditer(text)}
    return sorted(found)


@lru_cache(maxsize=8192)
def command_shape(cmd: str) -> str:
    """A command with everything a bot makes up on each visit taken out."""
    dropper = dropper_template([cmd])
    return dropper[0] if dropper else _MARKER.sub("busybox <m>", normalize_command(cmd))


def command_sequence(commands: list[str], keep: int = 8) -> tuple[str, str] | None:
    """Key and label of the first commands of a shell session, normalised."""
    norm = [normalize_command(c) for c in commands if isinstance(c, str) and c.strip()][:keep]
    if not norm:
        return None
    return "\n".join(norm), " ; ".join(norm[:3])[:160]


def pattern_id(kind: str, key: str) -> str:
    return hashlib.blake2b(f"{kind}\0{key}".encode()).hexdigest()[:16]



# Application protocols a source may speak, however the record reached us. A source that speaks
# several different ones is a broad scanner (Censys, Modat, Driftnet) rather than one exploit.
_WRONG_PORT = re.compile(r"^(?:wrong-port-|open-proxy)")
_ECHOED = re.compile(r"\becho(?: -\w+)? ['\"]?([A-Z]{5,12})\b")
_MARKER = re.compile(r"/bin/busybox\s+([A-Za-z0-9]{3,12})\b")


def record_protocols(e: dict[str, Any], detail: dict[str, Any], kind: str) -> set[str]:
    out: set[str] = set()
    for sid in e.get("ex") or ():
        if sid != "wrong-port-other" and _WRONG_PORT.match(str(sid)):
            out.add(str(sid).replace("wrong-port-", "").replace("open-proxy-http", "http")
                    .replace("open-proxy", "socks"))
    dx = e.get("dx") or {}
    if dx.get("id"):
        out.add(str(dx["id"]))
    proto = detail.get("protocol")
    if isinstance(proto, str) and proto not in ("", "unknown", "empty"):
        out.add(proto)
    if kind == "decoy":
        module = detail.get("module")
        if isinstance(module, str) and module and not out:
            out.add(module)
    return out


def server_notes(commands: list) -> tuple[dict[str, set[int]], list[str]]:
    """The ports a session's commands use on each server, and the made-up names it checks the
    shell with: small things that date a campaign's servers."""
    text = "\n".join(str(c) for c in commands)
    ports: dict[str, set[int]] = {}
    for m in _IP.finditer(text):
        host, _, port = m.group(0).partition(":")
        if port and 0 < int(port) < 65536:
            ports.setdefault(host, set()).add(int(port))
        elif text[:m.start()].lower().endswith("http://"):
            ports.setdefault(host, set()).add(80)
    names = dict.fromkeys(n for n in _MARKER.findall(text) if n.isupper() and len(n) >= 4)
    names.update(dict.fromkeys(_ECHOED.findall(text)))
    return ports, list(names)[:4]


def echo_marker(commands: list) -> str | None:
    """The make-up applet name a loader uses to check the shell (Mirai's ECCHI, variants' own):
    a strong key to group one variant's sources."""
    for cmd in commands:
        m = _MARKER.search(str(cmd))
        if m:
            name = m.group(1)
            # Real applets a bot legitimately calls; the marker is the made-up one.
            if name.lower() not in ("echo", "wget", "cat", "sh", "tftp", "busybox", "ash"):
                return name
    return None


class Source:
    __slots__ = ("ip", "first", "last", "n", "kinds", "ports", "ports_other", "antennas",
                 "patterns", "cc", "country", "asn", "org", "feeds", "score", "research",
                 "times", "sequence", "tarpit_s", "tarpit_durations", "summaries", "creds",
                 "services",
                 "hops", "sports_crafted", "sports_kernel", "tags", "conns", "clients",
                 "conn_times", "blind_creds", "waits",
                 "protocols", "pattern_hits", "logins", "accepted", "service_hits", "login_policy",
                 "ttls", "reused", "reuse_since")

    def __init__(self, ip: str, t: float) -> None:
        self.ip = ip
        self.first = self.last = t
        self.n = 0
        self.kinds: Counter = Counter()
        self.ports: Counter = Counter()
        self.ports_other = 0
        self.antennas: set[str] = set()
        self.patterns: set[str] = set()
        self.cc = self.country = self.org = None
        self.asn: int | None = None
        self.feeds: tuple[str, ...] = ()
        self.score: int | None = None
        self.research: str | None = None
        self.times: deque[float] = deque(maxlen=TIMES)
        self.sequence: deque[int] = deque(maxlen=TIMES)
        self.tarpit_s = 0.0
        self.tarpit_durations: deque[float] = deque(maxlen=TIMES)  # each visit, for the histogram
        self.summaries = 0
        self.creds: dict[tuple[str | None, str | None], int] = {}
        self.services: Counter = Counter()
        self.hops: Counter = Counter()
        # Source ports split by stack: the scanner's hand-crafted SYNs and the real
        # connections the kernel opens pick ports differently, so they are kept apart.
        self.sports_crafted: deque[int] = deque(maxlen=TIMES)
        self.sports_kernel: deque[int] = deque(maxlen=TIMES)
        self.tags: Counter = Counter()
        self.conns = 0
        self.conn_times: deque[float] = deque(maxlen=TIMES)
        # Seconds between the handshake and the first byte, one per listener payload.
        self.waits: deque[float] = deque(maxlen=TIMES)
        self.blind_creds = 0  # login attempts whose secret the decoy could not read (VNC)
        self.clients: dict[str, int] = {}
        # Distinct application protocols this source has spoken, in the order first seen: a
        # source that speaks several is a broad scanner/fingerprinter.
        self.protocols: OrderedDict[str, None] = OrderedDict()
        self.logins = 0  # shell sessions where the fake login let it in
        self.service_hits: Counter = Counter()  # records per protocol (connections, not creds)
        self.login_policy: str | None = None  # which rule the fake shell used to accept/refuse
        self.accepted: Counter = Counter()  # the credential pairs that got in
        # How many of this source's records fell under each pattern, so the profile can say
        # "this source, 12 times" next to "30 sources in all".
        self.pattern_hits: Counter = Counter()
        self.ttls: Counter = Counter()  # TTL of the connections the system opened
        self.reused = 0  # shell sessions that came straight in with a login that had worked before
        self.reuse_since: float | None = None


BUCKET_S = 600  # pattern activity in ten-minute steps


class Pattern:
    __slots__ = ("id", "kind", "key", "label", "members", "n", "first", "last", "buckets")

    def __init__(self, kind: str, key: str, label: str, t: float) -> None:
        self.id = pattern_id(kind, key)
        self.kind, self.key, self.label = kind, key, label
        self.members: set[str] = set()
        self.n = 0
        self.first = self.last = t
        self.buckets: Counter = Counter()


def rhythm(times: list[float], conn_times: list[float] | None = None) -> dict[str, Any] | None:
    """How regularly a source comes back: median gap and how much the gaps vary.

    Measured between connections when there are enough of them: a SYN and the decoy or session
    that follows it are one visit a fraction of a second apart, so counting every record would
    report that fraction as the source's rhythm instead of the gap between attempts.
    """
    series = conn_times if conn_times is not None and len(conn_times) >= 5 else times
    if len(series) < 5:
        return None
    gaps = [b - a for a, b in zip(series, series[1:], strict=False) if b > a]
    if len(gaps) < 4:
        return None
    median = statistics.median(gaps)
    if median <= 0:
        return None
    # A pause now and then (the sensor restarted, the line dropped) does not change the rhythm.
    steady = [g for g in gaps if g <= 10 * median]
    if len(steady) >= 0.9 * len(gaps):
        gaps = steady
    spread = statistics.pstdev(gaps) / statistics.mean(gaps)
    if spread < 0.25:
        kind = "regular (scripted)"
    elif spread < 1.0:
        kind = "fairly regular"
    else:
        kind = "bursty"
    return {"median_s": round(median, 2), "spread": round(spread, 2), "kind": kind}


def port_bands(ports: Counter, other: int = 0) -> dict[str, int]:
    """How many distinct ports fall in each range. When every port was hit once, a top-20 list
    says nothing; the spread across the ranges and the distinct count do. ``other`` is the ports
    seen but not kept individually (counted as dynamic, where most ephemeral ports land)."""
    system = sum(1 for p in ports if p < 1024)
    registered = sum(1 for p in ports if 1024 <= p <= 49151)
    dynamic = sum(1 for p in ports if p > 49151)
    return {"distinct": len(ports) + other, "system": system, "registered": registered,
            "dynamic": dynamic + other, "untracked": other}


_TARPIT_BUCKETS = ((0, 30), (30, 60), (60, 120), (120, 300), (300, 600), (600, 1200),
                   (1200, 3600), (3600, None))


def tarpit_timeouts(durations: list[float]) -> dict[str, Any] | None:
    """A histogram of how long a source stayed in the tarpit, and the one or two characteristic
    timeouts it comes back to. A fixed disconnect time is a trait of the bot's process, so it is
    part of its fingerprint (120/130 s for some families, ~17 min for others)."""
    if len(durations) < 3:
        return None
    hist = []
    for lo, hi in _TARPIT_BUCKETS:
        members = [d for d in durations if d >= lo and (hi is None or d < hi)]
        if members:
            hist.append({"lo": lo, "hi": hi, "n": len(members),
                         "typical": round(statistics.median(members))})
    # Characteristic timeouts: the typical value of each bucket holding at least a fifth of the
    # visits (and at least three), most-populated first.
    strong = sorted((b for b in hist if b["n"] >= max(3, 0.2 * len(durations))),
                    key=lambda b: -b["n"])
    return {"histogram": hist, "timeouts": [b["typical"] for b in strong[:2]],
            "visits": len(durations)}


def first_byte_wait(waits: list[float]) -> dict[str, Any] | None:
    """How long a client waits after the handshake before it sends: some scanners let the
    server speak first for a fixed time, and that time is a trait of the tool."""
    if not waits:
        return None
    median = statistics.median(waits)
    near = sum(1 for w in waits if abs(w - median) <= max(0.5, 0.15 * median))
    return {"median_s": round(median, 1), "n": len(waits),
            "steady": len(waits) >= 3 and near >= 0.8 * len(waits)}


_MOBILE = re.compile(r"(?i)\b(?:mobile|wireless|cellular|telefonia movil|gsm|lte)\b")
# Patterns that come from the program a source runs.
TOOL_KINDS = frozenset({"http", "tls", "wordlist", "commands", "variant", "marker",
                        "dropper", "host"})
TOGETHER_WIDE_S = 5.0
TOGETHER_S = 2.0  # sources that first show up this close may have been launched together


def _slash16(ip: str) -> str | None:
    return ".".join(ip.split(".")[:2]) if "." in ip else None


# What bots type first to get from a router's own command line to a shell.
OPENING_WORDS = frozenset({"enable", "system", "shell", "sh", "linuxshell", "su", "start", "bah",
                           "config terminal", "development", "ping ; sh", "ping; sh", "ping;sh"})
STUCK_MIN = 30  # how many times a source must repeat a step before it counts as blocked


def sweep(sequence: list[int]) -> str | None:
    """Whether the ports were walked in order."""
    if len(sequence) < 6 or len(set(sequence)) < 6:
        return None
    steps = [b - a for a, b in zip(sequence, sequence[1:], strict=False) if b != a]
    if not steps:
        return None
    up = sum(1 for s in steps if s > 0) / len(steps)
    if up > 0.9:
        return "ascending sweep"
    if up < 0.1:
        return "descending sweep"
    return "random order"


class Correlator:
    def __init__(self, keep_s: float, max_sources: int = 50_000, enabled: bool = True) -> None:
        self.keep_s = keep_s
        self.max_sources = max_sources
        self.enabled = enabled
        self.sources: dict[str, Source] = {}
        self.patterns: dict[str, Pattern] = {}
        self.last_prune = 0.0
        self.shells = ShellClusters()
        # Set by the app to the long memory's: when an address was first seen, and since when
        # there is a memory at all.
        self.first_of: Callable[[str], float | None] | None = None
        self.known_since: Callable[[], float | None] | None = None

    # -- feeding --------------------------------------------------------------------------

    def observe(self, e: dict[str, Any], now: float | None = None) -> list[tuple[str, str, str]]:
        """Take in one record; return the patterns it counted for, as (id, kind, label)."""
        joined: list[tuple[str, str, str]] = []
        if not self.enabled:
            return joined
        ip = e.get("ip")
        if not ip:
            return joined
        t = float(e.get("t", now or time.time()))
        s = self.sources.get(ip)
        if s is None:
            s = self.sources[ip] = Source(ip, t)
        s.first = min(s.first, t)
        s.last = max(s.last, t)
        kind = e.get("k", "")
        detail = e.get("d") or {}
        s.antennas.add(e.get("a", ""))
        geo = e.get("g") or {}
        if geo:
            s.cc, s.country = geo.get("cc"), geo.get("country")
            s.asn, s.org = geo.get("asn"), geo.get("org")
        if e.get("i"):
            s.feeds = tuple(e["i"])
        if e.get("sc") is not None:
            s.score = e["sc"]
        if e.get("rs"):
            s.research = e["rs"]
        if kind == "summary":
            # Counted from the raw records when the antenna sends them; on their own,
            # summaries still tell which ports and how much.
            s.summaries += 1
            counts = detail.get("counts") or {}
            if s.n == 0 or s.summaries > s.n:
                for p in detail.get("ports") or []:
                    if isinstance(p, int):
                        self._port(s, p)
                for k, v in counts.items():
                    if isinstance(v, int):
                        s.kinds[k] += v
            return joined
        s.n += 1
        s.kinds[kind] += 1
        if kind in CONNECTION_KINDS and not e.get("rep"):
            s.conns += 1
            s.conn_times.append(t)
        for tag in e.get("tg") or ():
            if tag in s.tags or len(s.tags) < 64:
                s.tags[tag] += 1
        s.times.append(t)
        port = e.get("dp")
        if isinstance(port, int):
            self._port(s, port)
            if kind == "syn":
                s.sequence.append(port)
        if kind == "syn":
            fp = tcp_fingerprint(detail)
            if fp:
                joined.append(self._join(s, "tcp", fp[0], fp[1], t))
            if isinstance(e.get("hop"), int):
                s.hops[e["hop"]] += 1
            if isinstance(detail.get("ttl"), int) and not _crafted_syn(detail) and (
                    detail["ttl"] in s.ttls or len(s.ttls) < 16):
                s.ttls[detail["ttl"]] += 1
            if isinstance(e.get("sp"), int):
                (s.sports_crafted if _crafted_syn(detail) else s.sports_kernel).append(e["sp"])
        elif kind in ("payload", "decoy", "session"):
            svc = str(detail.get("module") if kind == "decoy" else
                      detail.get("protocol") if kind == "payload" else "telnet")
            if not e.get("rep"):  # once per connection, like ``conns``: a decoy logs each step
                s.service_hits[svc if svc and svc not in ("empty", "None") else "unknown"] += 1
            for proto in record_protocols(e, detail, kind):
                s.protocols.setdefault(proto, None)
                if len(s.protocols) > 24:
                    s.protocols.popitem(last=False)
            if len(s.protocols) >= 3:
                protos = list(s.protocols)
                key = ",".join(sorted(protos))
                label = "multi-protocol: " + ", ".join(protos[:8])
                joined.append(self._join(s, "multi", key, label[:160], t))
            if kind == "payload" and isinstance(detail.get("first_byte_ms"), int):
                s.waits.append(detail["first_byte_ms"] / 1000)
            sig = payload_signature(kind, detail) if kind != "session" else None
            if sig:
                joined.append(self._join(s, sig[0], sig[1], sig[2], t))
            if kind == "session":
                if detail.get("login_policy"):
                    s.login_policy = str(detail["login_policy"])
                if detail.get("logged_in"):
                    s.logins += 1
                    acc = detail.get("accepted")
                    if isinstance(acc, list | tuple) and len(acc) == 2:
                        pair = (str(acc[0]), str(acc[1]))
                        # Kept in the record, because after a restart the earlier sessions that
                        # tell a login was already known may be gone.
                        if pair in s.accepted and len(detail.get("logins") or []) == 1:
                            e["ru"] = 1
                        if e.get("ru"):
                            s.reused += 1
                            s.reuse_since = min(s.reuse_since or t, t)
                        s.accepted[pair] += 1
                marker = echo_marker(detail.get("commands") or [])
                if marker:
                    joined.append(self._join(s, "marker", marker,
                                             f"check marker \"{marker}\"", t))
                drop = dropper_template(detail.get("commands") or [])
                if drop:
                    joined.append(self._join(s, "dropper", drop[0], drop[1], t))
                seq = command_sequence(detail.get("commands") or [])
                if seq:
                    joined.append(self._join(s, "commands", seq[0], seq[1], t))
                    placed = self.shells.add(ip, seq[0].split("\n"), t)
                    if placed is not None:
                        variant, members = placed
                        label = f"{len(variant.sequences)} variants of: {variant.label}"
                        for member, when in members:
                            other = self.sources.get(member)
                            if other is not None:
                                got = self._join(other, "variant", variant.key, label, when)
                                if member == ip:
                                    joined.append(got)
                        p = self.patterns.get(pattern_id("variant", variant.key))
                        if p is not None:
                            p.label = label
            if kind == "payload" and detail.get("protocol") == "http":
                fp = http_fingerprint(detail)
                if fp:
                    joined.append(self._join(s, "http", fp[0], fp[1], t))
            dx = e.get("dx") or {}
            if dx.get("ja4"):
                sni = next((v for k, v in dx.get("fields", []) if k.startswith("server name")),
                           "")
                label = f"JA4 {dx['ja4']}" + (f" · SNI {sni}" if sni and not
                                               sni.startswith("none") else "")
                if dx.get("ja4_common"):
                    label += " · common client"
                joined.append(self._join(s, "tls", dx["ja4"], label[:160], t))
            for sid in e.get("ex") or ():
                sig = BY_ID.get(sid)
                if sig is not None:
                    label = sig.name + (f" · {', '.join(sig.cves)}" if sig.cves else "")
                    joined.append(self._join(s, "exploit", sid, label, t))
            ind = e.get("ix") or {}
            for host in (ind.get("hosts") or [])[:4]:
                label = f"{host}{' · download and run' if ind.get('dropper') else ''}"
                joined.append(self._join(s, "host", host, label, t))
            for service, user, password in e.get("cr") or ():
                if user is None and password is None:
                    s.blind_creds += 1  # a login attempt we saw but could not read
                joined.extend(self._credential(s, service, user, password, t))
        elif kind == "tarpit_exit":
            dx = e.get("dx") or {}
            if dx.get("ja4"):
                label = f"JA4 {dx['ja4']}" + (" · common client" if dx.get("ja4_common") else "")
                joined.append(self._join(s, "tls", dx["ja4"], label, t))
            held = detail.get("duration_s")
            if isinstance(held, int | float):
                s.tarpit_s += float(held)
                s.tarpit_durations.append(float(held))
        for proto, label in e.get("ci") or ():
            key = f"{proto}: {label}"[:160]
            if key in s.clients or len(s.clients) < 16:
                s.clients[key] = s.clients.get(key, 0) + 1
            joined.append(self._join(s, "client", key, key, t))
        if (now or t) - self.last_prune > 60:
            self.prune(now or time.time())
        return joined

    def familiar(self, e: dict[str, Any]) -> bool:
        """Whether a session's commands are only part of what is known already: the usual words
        a Mirai bot opens with, or a longer sequence seen before, cut short or with steps left
        out. Such a session is a pattern of its own, but not news."""
        seq = command_sequence((e.get("d") or {}).get("commands") or [])
        if seq is None:
            return False
        steps = seq[0].split("\n")
        if all(s in OPENING_WORDS or s.endswith("busybox <check>") for s in steps):
            return True
        if len(steps) < 2:
            return False
        for p in self.patterns.values():
            if p.kind == "commands" and p.key != seq[0] and p.key.count("\n") >= len(steps):
                walk = iter(p.key.split("\n"))
                if all(step in walk for step in steps):
                    return True
        return False

    def replay(self, e: dict[str, Any], now: float | None = None) -> None:
        """Take in a record from the history. A rolled record (see ``repeats``) stands for many
        alike: the counters get all of them, as they had before the restart."""
        joined = self.observe(e, now)
        rl = e.get("rl")
        s = self.sources.get(e.get("ip") or "")
        if not isinstance(rl, dict) or s is None or not self.enabled:
            return
        extra = max(0, int(rl.get("n", 1)) - 1)
        last = float(rl.get("last", s.last))
        detail = e.get("d") or {}
        kind = e.get("k", "")
        s.n += extra
        s.kinds[kind] += extra
        s.last = max(s.last, last)
        for tag in e.get("tg") or ():
            if tag in s.tags:
                s.tags[tag] += extra
        if e.get("dp") in s.ports:
            s.ports[e["dp"]] += extra
        visits = [float(rl.get("first", last)) + dt for dt in rl.get("ts") or ()][1:]
        if extra >= len(visits) + 1 and visits:
            # Only the last visits of the hour kept their time: the first is far from them, and
            # would look like a pause.
            for times in (s.times, s.conn_times):
                if times and times[-1] == float(e.get("t", 0)):
                    times.pop()
        s.times.extend(visits)
        if kind == "syn":
            # observe() took the first source port; the row has the latest, that one included
            # unless there were too many.
            ports = s.sports_crafted if _crafted_syn(detail) else s.sports_kernel
            latest = list(rl.get("sp") or ())
            if ports and latest and ports[-1] == e.get("sp"):
                ports.pop()
            ports.extend(latest)
            if isinstance(e.get("hop"), int):
                s.hops[e["hop"]] += extra
            if detail.get("ttl") in s.ttls and not _crafted_syn(detail):
                s.ttls[detail["ttl"]] += extra
            for pid, _, _ in joined:
                self._hit_more(s, pid, extra, last)
            return
        # Only the first record of each connection counts as one; observe() had the row's own.
        conns = max(0, extra + 1 - int(rl.get("rep", 0)) - (0 if e.get("rep") else 1))
        s.conns += conns
        if conns:
            s.conn_times.extend(visits)
        s.service_hits["telnet" if kind == "session" else str(detail.get("module"))] += conns
        if kind == "session" and detail.get("logged_in"):
            s.logins += extra
            s.reused += max(0, int(rl.get("ru", 0)) - (1 if e.get("ru") else 0))
        for user, password, n in rl.get("acc") or ():
            s.accepted[(user, password)] += n
        if detail.get("logged_in") and isinstance(detail.get("accepted"), list) and rl.get("acc"):
            s.accepted[tuple(detail["accepted"])] -= 1  # observe() counted the first one
        for pid, pkind, _ in joined:
            if pkind not in ("cred", "wordlist"):
                self._hit_more(s, pid, extra, last)
        mine = Counter(tuple(c) for c in e.get("cr") or ())
        for service, user, password, n in rl.get("cr") or ():
            n -= mine[(service, user, password)]
            if n <= 0:
                continue
            if user is None and password is None:
                s.blind_creds += n
                continue
            self._credential(s, service, user, password, last)
            s.services[service or "?"] += n - 1
            if (user, password) in s.creds:
                s.creds[(user, password)] += n - 1
                self._hit_more(s, pattern_id("cred", f"{user}\0{password}"), n - 1, last)

    def _hit_more(self, s: Source, pid: str, n: int, t: float) -> None:
        p = self.patterns.get(pid)
        if p is None:
            return
        p.n += n
        p.last = max(p.last, t)
        p.buckets[int(t // BUCKET_S)] += n
        if pid in s.patterns:
            s.pattern_hits[pid] += n

    def record_vnc_password(self, ip: str, password: str, t: float) -> bool:
        """A VNC password recovered later (by the wordlist worker): attach it to the source so
        it shows in its credentials and groups it with others that tried the same one."""
        s = self.sources.get(ip)
        if s is None or not self.enabled:
            return False
        s.blind_creds = max(0, s.blind_creds - 1)  # it is no longer unreadable
        self._credential(s, "vnc", None, password, t)
        return True

    def _credential(self, s: Source, service: str | None, user: str | None,
                    password: str | None, t: float) -> list[tuple[str, str, str]]:
        if user is None and password is None:
            return []
        if service == "vnc" and password:
            password = password[:8]  # all that VNC uses; older records may hold more
        s.services[service or "?"] += 1
        pair = (user, password)
        if pair in s.creds:
            s.creds[pair] += 1
        elif len(s.creds) < MAX_CREDS:
            s.creds[pair] = 1
        else:
            return []
        out = [self._join(s, "cred", f"{user}\0{password}", cred_label(user, password, service), t)]
        if len(s.creds) == WORDLIST_OPENING and s.creds[pair] == 1:
            opening = list(s.creds)[:WORDLIST_OPENING]
            key = "\n".join(f"{u}\0{p}" for u, p in opening)
            label = "opens with " + ", ".join(cred_label(u, p, service) for u, p in opening)
            out.append(self._join(s, "wordlist", key, label[:160], t))
        return out

    def credential_pairs(self, window_s: float, now: float | None = None,
                         limit: int = 20_000) -> list[tuple[str | None, str | None, int, int]]:
        """Every (user, password) tried in the window, with sources and attempts."""
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        pairs: dict[tuple, list[int]] = {}
        for s in self.sources.values():
            if not s.creds or s.last < cutoff:
                continue
            for pair, n in s.creds.items():
                row = pairs.setdefault(pair, [0, 0])
                row[0] += 1
                row[1] += n
                if len(pairs) >= limit:
                    break
        return [(u, p, srcs, n) for (u, p), (srcs, n) in pairs.items()]

    def credentials(self, window_s: float, now: float | None = None,
                    limit: int = 40) -> dict[str, Any]:
        """The usernames and passwords tried in the window: how many sources, how many times."""
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        users: dict[str, list] = {}
        passwords: dict[str, list] = {}
        pairs: dict[tuple, list] = {}
        services: Counter = Counter()
        sources = 0
        for s in self.sources.values():
            if not s.creds or s.last < cutoff:
                continue
            sources += 1
            services.update(s.services)
            mine: tuple[Counter, Counter, Counter] = (Counter(), Counter(), Counter())
            for (user, password), n in s.creds.items():
                if user is not None:
                    mine[0][user] += n
                if password is not None:
                    mine[1][password] += n
                if (user, password) != (None, None):
                    mine[2][(user, password)] += n
            for table, counts in zip((users, passwords, pairs), mine, strict=True):
                for key, n in counts.items():
                    row = table.setdefault(key, [0, 0])
                    row[0] += 1
                    row[1] += n

        def top(table: dict) -> list:
            rows = sorted(table.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))[:limit]
            return [[k if not isinstance(k, tuple) else list(k), v[0], v[1]] for k, v in rows]

        return {"sources": sources, "users": top(users), "passwords": top(passwords),
                "pairs": [[*k, srcs, n, pattern_id("cred", f"{k[0]}\0{k[1]}")]
                          for k, srcs, n in top(pairs)],
                "services": services.most_common(),
                "distinct": {"users": len(users), "passwords": len(passwords),
                             "pairs": len(pairs)}}

    def _port(self, s: Source, port: int) -> None:
        if port in s.ports or len(s.ports) < MAX_PORTS:
            s.ports[port] += 1
        else:
            s.ports_other += 1

    def _join(self, s: Source, kind: str, key: str, label: str,
              t: float) -> tuple[str, str, str]:
        pid = pattern_id(kind, key)
        p = self.patterns.get(pid)
        if p is None:
            p = self.patterns[pid] = Pattern(kind, key, label, t)
        p.n += 1
        p.last = max(p.last, t)
        p.buckets[int(t // BUCKET_S)] += 1
        if len(p.members) < MAX_MEMBERS:
            p.members.add(s.ip)
        # A long wordlist fills the set with logins: what tells the tool or the campaign keeps
        # its own room.
        if len(s.patterns) < (MAX_SIGS if kind in ("cred", "wordlist") else 3 * MAX_SIGS):
            s.patterns.add(pid)
        if pid in s.patterns:
            s.pattern_hits[pid] += 1
        return pid, kind, p.label

    def prune(self, now: float) -> None:
        self.last_prune = now
        cutoff = now - self.keep_s
        self.sources = {ip: s for ip, s in self.sources.items() if s.last >= cutoff}
        if len(self.sources) > self.max_sources:
            keep = sorted(self.sources.values(), key=lambda s: s.last)[-self.max_sources:]
            self.sources = {s.ip: s for s in keep}
        self.patterns = {pid: p for pid, p in self.patterns.items() if p.last >= cutoff}
        oldest = int(cutoff // BUCKET_S)
        for p in self.patterns.values():
            p.members &= self.sources.keys()
            for b in [b for b in p.buckets if b < oldest]:
                del p.buckets[b]

    # -- questions ------------------------------------------------------------------------

    def _alive(self, ips, cutoff: float) -> list[Source]:
        out = []
        for ip in ips:
            s = self.sources.get(ip)
            if s is not None and s.last >= cutoff:
                out.append(s)
        return out

    @staticmethod
    def _summary(members: list[Source]) -> dict[str, Any]:
        cc = Counter(s.cc for s in members if s.cc)
        asn = Counter((s.asn, s.org) for s in members if s.asn)
        return {
            "sources": len(members),
            "listed": sum(1 for s in members if s.feeds),
            "research": sum(1 for s in members if s.research),
            "antennas": len({a for s in members for a in s.antennas}),
            "countries": [[k, v] for k, v in cc.most_common(4)],
            "networks": [[f"AS{a} {o or ''}".strip(), v] for (a, o), v in asn.most_common(3)],
            "first": min((s.first for s in members), default=None),
            "last": max((s.last for s in members), default=None),
        }

    def port_sets(self, cutoff: float) -> dict[tuple[int, ...], list[Source]]:
        groups: dict[tuple[int, ...], list[Source]] = {}
        for s in self.sources.values():
            if s.last >= cutoff and not s.ports_other and 2 <= len(s.ports) <= 32:
                groups.setdefault(tuple(sorted(s.ports)), []).append(s)
        return groups

    def port_set_patterns(self, cutoff: float) -> dict[str, tuple[str, list[str], int]]:
        """Port-set patterns with at least two sources: id -> (label, members, records)."""
        out = {}
        for ports, members in self.port_sets(cutoff).items():
            if len(members) >= 2:
                key = ",".join(map(str, ports))
                out[pattern_id("ports", key)] = (f"{len(ports)} ports: {key}"[:160],
                                                [m.ip for m in members],
                                                sum(m.n for m in members))
        return out

    def list_patterns(self, kind: str, window_s: float, min_sources: int = 2,
                      limit: int = 200, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        rows = []
        if kind == "ports":
            for ports, members in self.port_sets(cutoff).items():
                if len(members) >= min_sources:
                    key = ",".join(map(str, ports))
                    label = f"{len(ports)} ports: {key}"
                    rows.append({"id": pattern_id("ports", key), "kind": "ports",
                                 "label": label[:160],
                                 "records": sum(s.n for s in members),
                                 **self._summary(members)})
        else:
            for p in self.patterns.values():
                if p.kind != kind or p.last < cutoff:
                    continue
                members = self._alive(p.members, cutoff)
                if len(members) >= min_sources:
                    rows.append({"id": p.id, "kind": kind, "label": p.label, "records": p.n,
                                 **self._summary(members)})
        for r in rows:
            r["common"] = self.common(r["sources"])
        rows.sort(key=lambda r: (-r["sources"], -r["records"]))
        return rows[:limit]

    COMMON_SHARE = 0.15
    COMMON_MIN = 50

    def common(self, sources: int) -> bool:
        """Shared by so many sources that it describes the Internet rather than one actor."""
        return sources >= self.COMMON_MIN and sources >= self.COMMON_SHARE * len(self.sources)

    def curiosities(self, window_s: float, first_seen: Callable[[str], float | None],
                    since: float | None, now: float | None = None,
                    limit: int = 60) -> list[dict[str, Any]]:
        """What showed up for the first time in the window and is still rare.

        ``first_seen`` gives when a pattern was first seen ever (from the long memory, which
        goes back further); ``since`` is when that memory starts, so nothing is called new
        just because the memory is young.
        """
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        if since is not None and since > cutoff:
            cutoff = since  # before that, "first seen" means nothing
        rows = []
        for p in self.patterns.values():
            if p.kind not in CURIOUS_KINDS or p.last < cutoff:
                continue
            first = first_seen(p.id) or p.first
            if first < cutoff:
                continue
            members = self._alive(p.members, cutoff)
            if not members or len(members) > 3:
                continue
            rows.append({"id": p.id, "kind": p.kind, "label": p.label, "records": p.n,
                         "first": first, "ips": [s.ip for s in members],
                         **self._summary(members)})
        weight = {k: i for i, k in enumerate(CURIOUS_KINDS)}
        rows.sort(key=lambda r: (r["sources"], weight[r["kind"]], -r["first"]))
        return rows[:limit]

    def pattern(self, pid: str, window_s: float, now: float | None = None,
                limit: int = 1000) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        p = self.patterns.get(pid)
        if p is not None:
            members = self._alive(p.members, cutoff)
            start = int(cutoff // BUCKET_S) if cutoff else min(p.buckets, default=0)
            head = {"id": pid, "kind": p.kind, "label": p.label, "records": p.n,
                    "bucket_s": BUCKET_S,
                    "activity": [[b * BUCKET_S, n] for b, n in sorted(p.buckets.items())
                                 if b >= start]}
        else:
            for ports, group in self.port_sets(cutoff).items():
                key = ",".join(map(str, ports))
                if pattern_id("ports", key) == pid:
                    members = group
                    head = {"id": pid, "kind": "ports", "label": f"{len(ports)} ports: {key}",
                            "records": sum(s.n for s in group)}
                    break
            else:
                return None
        members.sort(key=lambda s: -s.n)
        return {**head, **self._summary(members),
                "members": [self._brief(s) for s in members[:limit]]}

    @staticmethod
    def _brief(s: Source) -> dict[str, Any]:
        return {"ip": s.ip, "n": s.n, "cc": s.cc, "asn": s.asn, "org": s.org,
                "listed": list(s.feeds), "research": s.research, "first": s.first,
                "last": s.last}

    def stuck_step(self, s: Source) -> dict[str, Any] | None:
        """When a source repeats the same incomplete step many times without getting past it:
        the sensor is holding it there. Grouped across sources (see ``blocked``), these say
        what in the sensor is worth improving."""
        k = s.kinds
        conns = sum(k.get(x, 0) for x in ("connect", "tarpit_enter", "decoy", "session"))
        if conns < STUCK_MIN:
            return None
        got_shell = bool(k.get("session") and s.service_hits.get("telnet", 0) and s.logins)
        if k.get("tarpit_enter", 0) >= 0.6 * conns and not got_shell:
            return {"step": "tarpit-banner", "count": k["tarpit_enter"],
                    "label": "held in the tarpit, waiting for the server banner"}
        if s.service_hits.get("rdp", 0) >= 0.6 * conns:
            return {"step": "rdp-handshake", "count": s.service_hits["rdp"],
                    "label": "RDP handshake never completes (the decoy does not finish "
                             "TLS + CredSSP)"}
        dropper = any(hits >= 3 and (p := self.patterns.get(pid)) is not None and p.kind
                      == "dropper" for pid, hits in s.pattern_hits.items())
        if dropper and k.get("session", 0) >= STUCK_MIN:
            return {"step": "dropper-loop", "count": k["session"],
                    "label": "reaches the dropper, then starts over"}
        return None

    def blocked(self) -> list[dict[str, Any]]:
        """The blocked-source steps across all sources, each with how many sources are stuck
        there and how many times in all — a priority list for improving the sensor."""
        by_step: dict[str, dict[str, Any]] = {}
        for s in self.sources.values():
            st = self.stuck_step(s)
            if st is None:
                continue
            row = by_step.setdefault(st["step"], {"step": st["step"], "label": st["label"],
                                                  "sources": 0, "repeats": 0})
            row["sources"] += 1
            row["repeats"] += st["count"]
        return sorted(by_step.values(), key=lambda r: -r["repeats"])

    @staticmethod
    def _ttl_mix(s: Source) -> list[list[int]] | None:
        """The TTLs of a source's own connections, when more than one is common."""
        total = sum(s.ttls.values())
        often = [[ttl, n] for ttl, n in sorted(s.ttls.items()) if n >= 0.1 * total]
        return often if total >= 10 and len(often) >= 2 else None

    @staticmethod
    def _login_phases(s: Source) -> dict[str, Any] | None:
        """Looking for a login, or coming back with one that worked: two different jobs."""
        sessions = s.kinds["session"]
        if not s.reused or sessions < 5:
            return None
        (user, password), n = s.accepted.most_common(1)[0]
        share = s.reused / sessions
        return {"phase": "reuse" if share >= 0.8 else "both", "sessions": sessions,
                "reused": s.reused, "since": s.reuse_since, "login": [user, password, n]}

    def _kernel_ports(self, s: Source) -> dict[str, Any] | None:
        habit = source_port_habit(list(s.sports_kernel), kernel=True)
        if habit is None or habit["habit"] != "sequential":
            return habit
        stacks = sum(1 for pid in s.patterns if (p := self.patterns.get(pid)) is not None
                     and p.kind == "tcp" and p.key.count(",") >= 2)
        if stacks < 2 and not _MOBILE.search(s.org or ""):
            return habit
        why = (f"{stacks} different systems answer from this address" if stacks >= 2
               else "this is a mobile operator's network")
        return {"habit": "nat-sequential", "text": "Source ports going up one after another, but "
                f"{why}: more likely a carrier's NAT handing out ports in order to several "
                "devices than one machine opening connections in a loop."}

    def _first(self, s: Source) -> float:
        """When a source really showed up: the long memory goes back further than the history,
        and after a restart every busy source would seem to start where the history does."""
        known = self.first_of(s.ip) if self.first_of is not None else None
        return min(s.first, known) if known is not None else s.first

    @staticmethod
    def _aim(s: Source) -> Any:
        """What a source goes for: the port most of its records hit, or its few ports."""
        total = sum(s.ports.values()) + s.ports_other
        if not total:
            return None
        port, n = s.ports.most_common(1)[0]
        if n >= 0.8 * total:
            return port
        return tuple(sorted(s.ports)) if len(s.ports) <= 8 and not s.ports_other else None

    def _launched_together(self, a: Source, b: Source) -> list[str]:
        """The traits two sources share besides what they go for; empty when that differs. The
        moment they appeared is not enough: with thousands of new sources a day, some pairs
        coincide."""
        aim = self._aim(a)
        if aim is None or aim != self._aim(b):
            return []
        same = []
        net = _slash16(a.ip)
        if (a.asn and a.asn == b.asn) or (net and net == _slash16(b.ip)):
            same.append("network")
        for pid in a.patterns & b.patterns:
            p = self.patterns.get(pid)
            if p is not None and p.kind == "tcp" and not self.common(len(p.members)):
                same.append("TCP fingerprint")
                break
        for pid in a.patterns & b.patterns:
            p = self.patterns.get(pid)
            if p is not None and p.kind in TOOL_KINDS and not self.common(len(p.members)):
                same.append("tool")
                break
        ra, rb = (rhythm(list(s.times), list(s.conn_times)) for s in (a, b))
        if ra and rb and ra["spread"] < 0.25 and rb["spread"] < 0.25 \
                and max(ra["median_s"], rb["median_s"]) <= 2 * min(ra["median_s"],
                                                                     rb["median_s"]):
            same.append("regular rhythm")
        # Few sources keep at one thing for days: two that appear together and both do is rare.
        if all(s.conns >= 500 and s.last - self._first(s) >= 86400 for s in (a, b)):
            same.append("days on end")
        return same

    def _starts(self) -> list[tuple[float, Source]]:
        """Sources by when they first showed up, without those already there when the memory
        began: their start is unknown."""
        begun = self.known_since() if self.known_since is not None else None
        edge = begun + 600 if begun is not None else 0.0
        return sorted(((t, s) for s in self.sources.values() if (t := self._first(s)) >= edge),
                      key=lambda x: (x[0], x[1].ip))

    def _linked(self, a: Source, t: float, b: Source, u: float) -> list[str]:
        """What ties two sources that first showed up at t and u: two traits do within a couple
        of seconds, three when the gap is a little wider."""
        gap = abs(u - t)
        if gap > TOGETHER_WIDE_S:
            return []
        same = self._launched_together(a, b)
        return same if len(same) >= (2 if gap <= TOGETHER_S else 3) else []

    def cohorts(self) -> list[tuple[str, list[str]]]:
        """Sources launched together, as (key, members): they first showed up within seconds,
        go for the same thing, and share enough other traits."""
        starts = self._starts()
        group: dict[str, set[str]] = {}
        for i, (t, a) in enumerate(starts):
            for u, b in itertools.islice(starts, i + 1, None):
                if u - t > TOGETHER_WIDE_S:
                    break
                if self._linked(a, t, b, u):
                    merged = group.get(a.ip, {a.ip}) | group.get(b.ip, {b.ip})
                    for ip in merged:
                        group[ip] = merged
        unique = {id(m): m for m in group.values()}
        return [(pattern_id("cohort", min(m)), sorted(m)) for m in unique.values()]

    def started_with(self, s: Source) -> list[dict[str, Any]]:
        """The other sources launched with this one, with the gap and what they share. A source
        tied to one of them belongs too, even if it has less in common with this one."""
        begun = self.known_since() if self.known_since is not None else None
        t = self._first(s)
        if begun is not None and t < begun + 600:
            return []
        near = [(b, u) for b in self.sources.values()
                if b is not s and abs((u := self._first(b)) - t) <= 3 * TOGETHER_WIDE_S]
        found: dict[str, dict[str, Any]] = {}
        todo = [(s, t)]
        while todo and len(found) < 20:
            a, at = todo.pop(0)
            for b, u in near:
                if b.ip in found or b is a:
                    continue
                same = self._linked(a, at, b, u)
                if same:
                    found[b.ip] = {"ip": b.ip, "gap_s": round(u - t, 3), "same": ["target", *same],
                                   "cc": b.cc, "asn": b.asn, "org": b.org, "n": b.n}
                    if a is not s:
                        found[b.ip]["through"] = a.ip
                    todo.append((b, u))
        return sorted(found.values(), key=lambda r: abs(r["gap_s"]))

    def profile(self, ip: str) -> dict[str, Any] | None:
        s = self.sources.get(ip)
        if s is None:
            return None
        patterns = []
        for pid in s.patterns:
            p = self.patterns.get(pid)
            if p is not None:
                n = len(p.members & self.sources.keys())
                patterns.append({"id": pid, "kind": p.kind, "label": p.label, "sources": n,
                                 "common": self.common(n), "n": s.pattern_hits.get(pid, 0)})
        if 2 <= len(s.ports) <= 32 and not s.ports_other:
            key = ",".join(map(str, sorted(s.ports)))
            same = sum(1 for o in self.sources.values()
                       if o is not s and not o.ports_other and len(o.ports) == len(s.ports)
                       and o.ports.keys() == s.ports.keys())
            patterns.append({"id": pattern_id("ports", key), "kind": "ports",
                             "label": f"{len(s.ports)} ports: {key}"[:160], "sources": same + 1,
                             "common": self.common(same + 1)})
        # Patterns most of the Internet shares (the stock Linux TCP stack) say little about
        # this source: they go last.
        patterns.sort(key=lambda p: (p["common"], -p["sources"]))
        patterns.sort(key=lambda p: -p["sources"])
        return {
            **self._brief(s),
            "country": s.country,
            "kinds": dict(s.kinds),
            "connections": s.conns,
            "clients": [[k, n] for k, n in s.clients.items()],
            "ports": [[p, c] for p, c in s.ports.most_common()],
            "ports_other": s.ports_other,
            "port_bands": port_bands(s.ports, s.ports_other),
            "antennas": sorted(s.antennas),
            "score": s.score,
            "tarpit_s": round(s.tarpit_s, 1),
            "tarpit_timeouts": tarpit_timeouts(list(s.tarpit_durations)),
            "first_byte": first_byte_wait(list(s.waits)),
            "blocked": self.stuck_step(s),
            "started_with": self.started_with(s),
            "ttl_mix": self._ttl_mix(s),
            "login_phases": self._login_phases(s),
            "credentials": [[u, p, n] for (u, p), n in list(s.creds.items())[:MAX_CREDS]],
            "services": dict(s.service_hits),
            "silent": s.kinds["connect"],
            "rhythm": rhythm(list(s.times), list(s.conn_times)),
            "hops": [[h, n] for h, n in s.hops.most_common(5)],
            "tags": [{**describe(t), "n": n} for t, n in s.tags.most_common()
                     if t in set(drop_generic_actor(s.tags))],
            "attack": [attack.describe(t) for t in attack.techniques(
                (t for t, _ in s.tags.most_common()), "syn")],
            "verdict": verdict(s.tags, s.research, bool(s.feeds)),
            # Declared a research scanner by one source, yet its network is in Spamhaus DROP:
            # the reputation wins, the verdict leans suspicious, and the card says so.
            "conflict": ("research-vs-drop" if s.research and "spamhaus-drop" in s.feeds
                         else None),
            "source_ports": source_port_habit(list(s.sports_crafted)),
            "source_ports_kernel": self._kernel_ports(s),
            "logins": s.logins,
            "accepted": [[u, p, n] for (u, p), n in s.accepted.most_common(10)],
            "rejected": [[u, p, n] for (u, p), n in
                         sorted(s.creds.items(), key=lambda kv: -kv[1])
                         if (u, p) not in s.accepted][:10],
            "login_policy": s.login_policy,
            "targets": device_families(list(s.creds) + list(s.accepted)),
            "sweep": sweep(list(s.sequence)),
            "patterns": patterns,
            "neighbours": self.neighbours(ip),
            "rir_note": rir_mismatch(ip, s.cc),
            "same_network": sum(1 for o in self.sources.values()
                                if s.asn and o.asn == s.asn) - (1 if s.asn else 0),
        }

    def neighbours(self, ip: str, limit: int = 50) -> list[dict[str, Any]]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        net = ipaddress.ip_network(f"{ip}/{24 if addr.version == 4 else 48}", strict=False)
        out = []
        for other, s in self.sources.items():
            if other == ip:
                continue
            try:
                if ipaddress.ip_address(other) in net:
                    out.append(self._brief(s))
            except ValueError:
                continue
        out.sort(key=lambda b: -b["n"])
        return out[:limit]

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "sources": len(self.sources),
                "patterns": len(self.patterns), "max_sources": self.max_sources}


# -- comparing, networks and timing -------------------------------------------------------------

def jaccard(a: set, b: set) -> float | None:
    if not a and not b:
        return None
    return round(len(a & b) / len(a | b), 2)


def pearson(xs: list[float], ys: list[float]) -> float | None:
    if len(xs) < 3 or len(set(xs)) < 2 or len(set(ys)) < 2:
        return None
    return round(statistics.correlation(xs, ys), 2)


class Investigations:
    """Questions that look at several sources or patterns at once."""

    def __init__(self, corr: Correlator) -> None:
        self.corr = corr

    def _fingerprints(self, s: Source) -> set[str]:
        return {pid for pid in s.patterns
                if (p := self.corr.patterns.get(pid)) is not None and p.kind == "tcp"}

    def compare_sources(self, a: str, b: str) -> dict[str, Any] | None:
        sa, sb = self.corr.sources.get(a), self.corr.sources.get(b)
        if sa is None or sb is None:
            return None
        pa, pb = set(sa.patterns), set(sb.patterns)
        label = {pid: (p.kind, p.label) for pid in pa | pb
                 if (p := self.corr.patterns.get(pid)) is not None}
        shared = [{"id": pid, "kind": label[pid][0], "label": label[pid][1]}
                  for pid in pa & pb if pid in label]
        fa, fb = self._fingerprints(sa), self._fingerprints(sb)
        overlap = max(0.0, min(sa.last, sb.last) - max(sa.first, sb.first))
        return {
            "a": self.corr.profile(a), "b": self.corr.profile(b),
            "same": {
                "ports": jaccard(set(sa.ports), set(sb.ports)),
                "shared_ports": sorted(set(sa.ports) & set(sb.ports))[:64],
                "patterns": jaccard(pa, pb),
                "shared_patterns": shared,
                "tcp_fingerprint": bool(fa & fb),
                "network": bool(sa.asn and sa.asn == sb.asn),
                "country": bool(sa.cc and sa.cc == sb.cc),
                "antennas": sorted(sa.antennas & sb.antennas),
                "overlap_s": round(overlap, 1),
            },
        }

    def similar(self, ip: str, limit: int = 10) -> list[dict[str, Any]] | None:
        """The sources most like this one: ports, patterns, tags, TCP fingerprint, network.

        Useful when a source belongs to no pattern: its nearest neighbours often tell what it
        is. Each match says why it is close.
        """
        s = self.corr.sources.get(ip)
        if s is None:
            return None
        ports, pats, tags = set(s.ports), set(s.patterns), set(s.tags)
        tcp = self._fingerprints(s)
        out = []
        for other in self.corr.sources.values():
            if other is s:
                continue
            op = set(other.ports)
            if not (ports & op) and not (pats & other.patterns):
                continue
            jp = jaccard(ports, op) or 0.0
            jpat = jaccard(pats, set(other.patterns)) or 0.0
            jtag = jaccard(tags, set(other.tags)) or 0.0
            same_tcp = bool(tcp & self._fingerprints(other))
            same_net = bool(s.asn and other.asn == s.asn)
            score = (0.35 * jp + 0.3 * jpat + 0.15 * jtag + 0.1 * same_tcp + 0.1 * same_net)
            if score < 0.2:
                continue
            why = []
            if jp >= 0.5:
                why.append(f"ports {round(jp * 100)}% alike")
            shared = len(pats & other.patterns)
            if shared:
                why.append(f"{shared} shared pattern{'s' if shared > 1 else ''}")
            if jtag >= 0.5 and tags:
                why.append("same tags")
            if same_tcp:
                why.append("same TCP fingerprint")
            if same_net:
                why.append("same network")
            out.append((score, other, why))
        out.sort(key=lambda x: -x[0])
        return [{**self.corr._brief(o), "score": round(sc, 2), "why": why}
                for sc, o, why in out[:limit]]

    INFRA_KINDS = ("host", "commands")
    INFRA_MEMBERS = 25
    INFRA_NODES = 80

    def infrastructure(self, ip: str) -> dict[str, Any] | None:
        """Download servers and scripts this source shares with others, two steps out.

        Nodes are sources and the servers (or command scripts) they point to; an edge joins a
        source to a server it named. Nothing is contacted: servers are only names read in
        payloads and shell sessions.
        """
        s = self.corr.sources.get(ip)
        if s is None:
            return None
        nodes: dict[str, dict[str, Any]] = {}
        edges: set[tuple[str, str]] = set()

        def add_source(src: Source) -> None:
            if src.ip not in nodes:
                nodes[src.ip] = {"id": src.ip, "type": "source", **self.corr._brief(src)}

        add_source(s)
        frontier = [s]
        for _step in range(2):
            nxt: list[Source] = []
            for src in frontier:
                for pid in sorted(src.patterns):
                    p = self.corr.patterns.get(pid)
                    if p is None or p.kind not in self.INFRA_KINDS:
                        continue
                    if pid not in nodes:
                        if len(nodes) >= self.INFRA_NODES:
                            break
                        alive = [m for m in p.members if m in self.corr.sources]
                        nodes[pid] = {"id": pid, "type": p.kind, "label": p.label,
                                      "sources": len(alive)}
                        for m in sorted(alive, key=lambda m: -self.corr.sources[m].n)[
                                :self.INFRA_MEMBERS]:
                            if len(nodes) >= self.INFRA_NODES:
                                break
                            other = self.corr.sources[m]
                            if other.ip not in nodes:
                                add_source(other)
                                nxt.append(other)
                            edges.add((other.ip, pid))
                    edges.add((src.ip, pid))
            frontier = nxt
        return {"root": ip, "nodes": list(nodes.values()),
                "edges": [list(e) for e in sorted(edges)],
                "truncated": len(nodes) >= self.INFRA_NODES}

    def compare_patterns(self, a: str, b: str, window_s: float,
                         now: float | None = None) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        pa = self.corr.pattern(a, window_s, now, limit=100_000)
        pb = self.corr.pattern(b, window_s, now, limit=100_000)
        if pa is None or pb is None:
            return None
        ma = {m["ip"] for m in pa["members"]}
        mb = {m["ip"] for m in pb["members"]}
        both = sorted(ma & mb)
        activity = None
        oa, ob = self.corr.patterns.get(a), self.corr.patterns.get(b)
        if oa is not None and ob is not None:
            buckets = sorted(set(oa.buckets) | set(ob.buckets))
            activity = pearson([oa.buckets.get(k, 0) for k in buckets],
                               [ob.buckets.get(k, 0) for k in buckets])
        ca = {c for c, _ in pa["countries"]}
        cb = {c for c, _ in pb["countries"]}
        for p in (pa, pb):
            p["members"] = p["members"][:50]
        return {"a": pa, "b": pb,
                "same": {"members": len(both), "members_jaccard": jaccard(ma, mb),
                         "shared_members": both[:200], "activity_correlation": activity,
                         "countries": sorted(ca & cb)}}

    def network(self, asn: int | None = None, net: str | None = None) -> dict[str, Any] | None:
        if net is not None:
            try:
                network = ipaddress.ip_network(net, strict=False)
            except ValueError:
                return None

            def inside(s: Source) -> bool:
                try:
                    return ipaddress.ip_address(s.ip) in network
                except ValueError:
                    return False
            members = [s for s in self.corr.sources.values() if inside(s)]
            name = str(network)
        elif asn is not None:
            members = [s for s in self.corr.sources.values() if s.asn == asn]
            org = next((s.org for s in members if s.org), "")
            name = f"AS{asn} {org or ''}".strip()
        else:
            return None
        if not members:
            return {"name": name, "sources": 0, "members": []}
        ports: Counter = Counter()
        kinds: Counter = Counter()
        patterns: Counter = Counter()
        hours: Counter = Counter()
        subnets: Counter = Counter()
        for s in members:
            ports.update(dict(s.ports))
            kinds.update(dict(s.kinds))
            patterns.update(s.patterns)
            for t in s.times:
                hours[int(t // 3600)] += 1
            try:
                prefix = 24 if ipaddress.ip_address(s.ip).version == 4 else 48
                subnets[str(ipaddress.ip_network(f"{s.ip}/{prefix}", strict=False))] += 1
            except ValueError:
                pass
        top_patterns = []
        for pid, n in patterns.most_common(12):
            p = self.corr.patterns.get(pid)
            if p is not None:
                top_patterns.append({"id": pid, "kind": p.kind, "label": p.label, "sources": n})
        members.sort(key=lambda s: -s.n)
        return {
            **Correlator._summary(members), "name": name, "asn": asn, "net": net,
            "records": sum(s.n for s in members),
            "kinds": dict(kinds), "ports": [[p, c] for p, c in ports.most_common(20)],
            "patterns": top_patterns,
            "subnets": [[k, v] for k, v in subnets.most_common(20)],
            "hours": [[h * 3600, n] for h, n in sorted(hours.items())],
            "members": [Correlator._brief(s) for s in members[:200]],
        }

    def timing(self, pid: str, window_s: float, now: float | None = None,
               rows: int = 40) -> dict[str, Any] | None:
        """When each of the busiest members of a pattern was active, for a grid."""
        now = time.time() if now is None else now
        found = self.corr.pattern(pid, window_s, now, limit=100_000)
        if found is None:
            return None
        cutoff = now - window_s if window_s else 0.0
        members = []
        starts = []
        for m in found["members"][:rows]:
            s = self.corr.sources.get(m["ip"])
            if s is None:
                continue
            times = [round(t, 1) for t in s.times if t >= cutoff]
            if not times:
                continue
            members.append({"ip": s.ip, "cc": s.cc, "n": s.n, "times": times,
                            "listed": bool(s.feeds)})
            starts.append(min(times))
        spread = None
        if len(starts) >= 2:
            starts.sort()
            spread = round(statistics.median(b - a for a, b in
                                             zip(starts, starts[1:], strict=False)), 1)
        span = (max(starts) - min(starts)) if starts else None
        if span is None:
            shape = None
        elif len(starts) >= 3 and span <= 600:
            shape = "started together (within ten minutes)"
        elif spread is not None and spread > 0 and len(starts) >= 4 and \
                statistics.pstdev([b - a for a, b in zip(starts, starts[1:], strict=False)]) \
                < 0.3 * spread:
            shape = "started one after another at a steady pace"
        else:
            shape = "started independently"
        first = min((min(m["times"]) for m in members), default=now)
        # Draw from the first record shown, not from the start of the window.
        start = max(cutoff, first - max(30.0, (now - first) * 0.02))
        return {"id": pid, "label": found["label"], "kind": found["kind"],
                "from": start, "to": now, "members": members, "start_span_s": span,
                "shape": shape}


# Pattern kinds strong enough to tie two sources to one campaign. TCP fingerprints and port
# sets are left out: thousands of unrelated sources share them.
CAMPAIGN_KINDS = ("exploit", "host", "wordlist", "commands", "variant", "marker", "multi",
                  "http", "tls", "payload", "decoy", "cred", "dropper")
CAMPAIGN_MAX_MEMBERS = 150  # bigger patterns are background noise, not a campaign


class Analysis:
    """Views over all sources at once: campaigns, ports scanned together, scanners."""

    def __init__(self, corr: Correlator) -> None:
        self.corr = corr

    def campaign_input(self, window_s: float, now: float | None = None) -> list[tuple]:
        """Pattern memberships to group (call on the event loop; cheap)."""
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        out = []
        for p in self.corr.patterns.values():
            if p.kind not in CAMPAIGN_KINDS or p.last < cutoff:
                continue
            members = sorted(s.ip for s in self.corr._alive(p.members, cutoff))
            if 2 <= len(members) <= CAMPAIGN_MAX_MEMBERS:
                out.append((p.id, p.kind, p.label, members))
        return out

    @staticmethod
    def group_campaigns(memberships: list[tuple], min_shared: int = 2, max_groups: int = 30,
                        max_nodes: int = 400) -> list[dict[str, Any]]:
        """Tie sources sharing ``min_shared`` patterns; can run in a thread."""
        shared: Counter = Counter()
        pair_patterns: dict[tuple[str, str], list[str]] = defaultdict(list)
        labels = {pid: (kind, label) for pid, kind, label, _ in memberships}
        for pid, _, _, members in memberships:
            for i, a in enumerate(members):
                for b in members[i + 1:]:
                    shared[(a, b)] += 1
                    if len(pair_patterns[(a, b)]) < 8:
                        pair_patterns[(a, b)].append(pid)
        edges = [(a, b, n) for (a, b), n in shared.items() if n >= min_shared]
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for a, b, _ in edges:
            parent[find(a)] = find(b)
        groups: dict[str, list[str]] = defaultdict(list)
        for ip in list(parent):
            groups[find(ip)].append(ip)
        out, nodes_left = [], max_nodes
        for members in sorted(groups.values(), key=len, reverse=True)[:max_groups]:
            if nodes_left <= 0:
                break
            members = sorted(members)[:nodes_left]
            nodes_left -= len(members)
            keep = set(members)
            group_edges = [{"a": a, "b": b, "shared": n} for a, b, n in edges
                           if a in keep and b in keep]
            counts: Counter = Counter()
            for e in group_edges:
                counts.update(pair_patterns[(e["a"], e["b"])])
            out.append({"members": members, "edges": group_edges,
                        "patterns": [{"id": pid, "kind": labels[pid][0],
                                      "label": labels[pid][1], "pairs": n}
                                     for pid, n in counts.most_common(8)]})
        return out

    def describe_campaigns(self, groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add what is known about each member (call on the event loop)."""
        out = []
        for g in groups:
            sources = [self.corr.sources[ip] for ip in g.pop("members")
                       if ip in self.corr.sources]
            if not sources:
                continue
            out.append({
                "sources": len(sources),
                "nodes": [{"ip": s.ip, "cc": s.cc, "org": s.org, "asn": s.asn,
                           "listed": list(s.feeds), "research": s.research, "n": s.n}
                          for s in sources],
                **g,
                **{k: v for k, v in self.corr._summary(sources).items()
                   if k in ("countries", "networks", "first", "last", "listed")},
            })
        return out

    def port_sets(self, window_s: float, now: float | None = None) -> list[frozenset]:
        """The ports of each source in the window (call on the event loop; cheap)."""
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        return [frozenset(s.ports) for s in self.corr.sources.values()
                if s.last >= cutoff and s.ports]

    @staticmethod
    def port_matrix(sets: list[frozenset], top: int = 30, min_support: int = 3,
                    max_ports: int = 20) -> dict[str, Any]:
        """Which ports the same sources scan: counts for the busiest ports, and the pairs
        found together far more often than chance would say (lift). Pairs are counted over
        sources that touched at most ``max_ports`` ports: wide sweeps scan everything
        together and say nothing about target lists. Can run in a thread."""
        total = len(sets)
        freq: Counter = Counter(p for ports in sets for p in ports)
        ports = [p for p, _ in freq.most_common(top)]
        index = {p: i for i, p in enumerate(ports)}
        matrix = [[0] * len(ports) for _ in ports]
        pairs: Counter = Counter()
        narrow = 0
        for s in sets:
            mine = [index[p] for p in s if p in index]
            for a in mine:
                row = matrix[a]
                for b in mine:
                    row[b] += 1
            if 2 <= len(s) <= max_ports:
                narrow += 1
                kept = sorted(p for p in s if freq[p] >= min_support)
                for i, a in enumerate(kept):
                    for b in kept[i + 1:]:
                        pairs[(a, b)] += 1
        narrow_freq: Counter = Counter(p for s in sets if 2 <= len(s) <= max_ports for p in s)
        lifted = []
        for (a, b), n in pairs.items():
            if n < min_support:
                continue
            expected = narrow_freq[a] * narrow_freq[b] / narrow if narrow else 0
            lift = n / expected if expected else 0
            if lift >= 3:
                lifted.append({"a": a, "b": b, "sources": n, "lift": round(lift, 1),
                               "a_sources": narrow_freq[a], "b_sources": narrow_freq[b]})
        lifted.sort(key=lambda x: (-x["sources"] * min(x["lift"], 50), -x["lift"]))
        return {"sources": total, "narrow_sources": narrow, "max_ports": max_ports,
                "ports": ports, "port_sources": [freq[p] for p in ports],
                "matrix": matrix, "together": lifted[:40]}

    def undeclared_scanners(self, window_s: float, now: float | None = None,
                            min_ports: int = 40, limit: int = 100) -> dict[str, Any]:
        """Sources that scan like research scanners but are in no published list."""
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        rows = []
        for s in self.corr.sources.values():
            if s.last < cutoff or s.research:
                continue
            distinct = len(s.ports) + s.ports_other
            if distinct < min_ports:
                continue
            syn_share = s.kinds.get("syn", 0) / max(1, s.n)
            attacks = sum(1 for pid in s.patterns if (p := self.corr.patterns.get(pid))
                          is not None and p.kind in ("exploit", "cred", "wordlist", "host"))
            rows.append({"ip": s.ip, "ports": distinct, "records": s.n,
                         "syn_share": round(syn_share, 2), "attacks": attacks, "cc": s.cc,
                         "asn": s.asn, "org": s.org, "listed": list(s.feeds)})
        rows.sort(key=lambda r: (r["attacks"] > 0, -r["ports"]))
        networks: dict[tuple, list] = defaultdict(list)
        for r in rows:
            if r["asn"] and not r["attacks"]:
                networks[(r["asn"], r["org"])].append(r["ip"])
        nets = sorted(([f"AS{a} {o or ''}".strip(), len(ips), ips[:5]]
                       for (a, o), ips in networks.items() if len(ips) >= 3),
                      key=lambda x: -x[1])
        return {"sources": rows[:limit], "networks": nets[:20], "min_ports": min_ports}
