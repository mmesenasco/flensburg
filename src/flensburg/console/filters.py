"""The page's filters, on the server: for exports, address lists and saved views.

The keys are the ones the page keeps in its address (``#ioc=yes&ports=22``), so a view, an
export and the screen always agree.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from .intel import BY_ID
from .repeats import count
from .tags import VERDICTS, verdict

KINDS = ("syn", "connect", "payload", "decoy", "session", "tarpit_enter", "tarpit_exit", "udp",
         "icmp", "summary")
PROTOS = ("tcp", "udp", "icmp", "mixed")
DEFAULT_WINDOW = 900
SPLIT = re.compile(r"[\s,;]+")


class FilterError(ValueError):
    pass


def _list(value: str | None) -> list[str]:
    return [x for x in SPLIT.split(value or "") if x]


def _ports(value: str | None) -> list[tuple[int, int]]:
    out = []
    for item in _list(value):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", item)
        if m:
            lo = int(m.group(1))
            hi = int(m.group(2) or lo)
            if lo <= hi:
                out.append((lo, hi))
    return out


def _nets(value: str | None) -> list:
    out = []
    for item in _list(value):
        if ":" in item and "/" not in item and item.endswith("::"):
            out.append(item.lower()[:-1])  # "2001:db8::" is a prefix, as on the page
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            if ":" in item:  # a prefix typed as text, as the page accepts it
                out.append(item.lower().rstrip(":") + ":")
    return out


def _asns(value: str | None) -> set[int]:
    out = set()
    for item in _list(value):
        item = item.lower().removeprefix("as")
        if item.isdigit():
            out.add(int(item))
    return out


@dataclass
class Filters:
    window: int = DEFAULT_WINDOW
    kinds: set[str] = field(default_factory=lambda: set(KINDS))
    protos: set[str] = field(default_factory=lambda: set(PROTOS))
    antennas: set[str] | None = None
    ioc: str = "any"
    feeds: set[str] = field(default_factory=set)
    ports: list = field(default_factory=list)
    noports: list = field(default_factory=list)
    src: list = field(default_factory=list)
    nosrc: list = field(default_factory=list)
    cc: set[str] = field(default_factory=set)
    nocc: set[str] = field(default_factory=set)
    asn: set[int] = field(default_factory=set)
    noasn: set[int] = field(default_factory=set)
    text: str | None = None
    regex: re.Pattern | None = None
    data: bool = False
    research: str = "show"
    network: str = ""  # "", "cloud", "nocloud" or "tor"
    min_score: int = 0
    multi: bool = False
    # Only sources that a single antenna has seen in the window, whatever the other filters.
    single: bool = False
    min_n: int = 0
    max_n: int = 0
    label: str | None = None
    exploit: str | None = None  # "any", "exploit", "recon", or a signature id
    # Labels of sources ("ip" -> label), set by the caller when the label filter is used.
    labels: dict[str, str] = field(default_factory=dict)
    # Antennas that saw each source in the window, filled while records are read.
    seen_by: dict[str, set] = field(default_factory=dict)
    # Verdict ("malicious", "suspicious", "benign", "unknown") and tag of whole sources.
    # Only the first record of each connection (records of the same one carry "rep").
    one_line: bool = False
    verdict: str | None = None
    tag: str | None = None
    # Tags of each source over the whole window, filled while records are read.
    tags_by: dict[str, set] = field(default_factory=dict)

    @property
    def per_source(self) -> bool:
        """Filters that need every matching record of a source before deciding."""
        return (self.multi or self.single or bool(self.min_n) or bool(self.max_n)
                or bool(self.verdict) or bool(self.tag))

    @classmethod
    def from_query(cls, q: Mapping[str, str]) -> Filters:
        f = cls()
        try:
            if "w" in q:
                f.window = max(0, int(q["w"]))
            if "sc" in q:
                f.min_score = max(0, int(q["sc"]))
            if "minn" in q:
                f.min_n = max(0, int(q["minn"]))
            if "maxn" in q:
                f.max_n = max(0, int(q["maxn"]))
        except ValueError:
            raise FilterError("w, sc, minn and maxn are integers") from None
        if q.get("ex"):
            f.exploit = q["ex"].strip()
        if q.get("lab"):
            f.label = q["lab"].strip().lower()
        if "k" in q:
            f.kinds = set(_list(q["k"]))
        if "p" in q:
            f.protos = set(_list(q["p"]))
        if "a" in q:
            f.antennas = set(_list(q["a"]))
        f.ioc = q.get("ioc", "any")
        if f.ioc not in ("any", "yes", "no"):
            raise FilterError("ioc is any, yes or no")
        f.feeds = set(_list(q.get("feeds")))
        f.ports, f.noports = _ports(q.get("ports")), _ports(q.get("noports"))
        f.src, f.nosrc = _nets(q.get("src")), _nets(q.get("nosrc"))
        f.cc = {x.upper() for x in _list(q.get("cc"))}
        f.nocc = {x.upper() for x in _list(q.get("nocc"))}
        f.asn, f.noasn = _asns(q.get("asn")), _asns(q.get("noasn"))
        text = (q.get("text") or "").strip()
        if len(text) > 200:
            raise FilterError("the content filter is limited to 200 characters")
        m = re.fullmatch(r"/(.+)/(i?)", text)
        if m:
            try:
                f.regex = re.compile(m.group(1), re.IGNORECASE)
            except re.error as exc:
                raise FilterError(f"invalid regex: {exc}") from None
        elif text:
            f.text = text.lower()
        f.data = q.get("data") == "1"
        f.one_line = q.get("conn") == "1"
        f.research = q.get("rs", "show")
        if f.research not in ("show", "hide", "only"):
            raise FilterError("rs is show, hide or only")
        f.network = q.get("net", "")
        if f.network not in ("", "cloud", "nocloud", "tor"):
            raise FilterError("net is cloud, nocloud or tor")
        f.multi = q.get("multi") == "1"
        f.single = q.get("one") == "1"
        if q.get("vd"):
            if q["vd"] not in VERDICTS:
                raise FilterError(f"vd is one of {', '.join(VERDICTS)}")
            f.verdict = q["vd"]
        if q.get("tag"):
            f.tag = q["tag"].strip()[:120]
        if f.multi and f.single:
            raise FilterError("multi and one cannot both be set")
        return f

    @staticmethod
    def ports_of(e: Mapping[str, Any]) -> list[int]:
        if "dp" in e:
            return [e["dp"]]
        ports = (e.get("d") or {}).get("ports")
        return [p for p in ports if isinstance(p, int)] if isinstance(ports, list) else []

    def _in_nets(self, ip: str, nets: list) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for n in nets:
            if isinstance(n, str):
                if ip.lower().startswith(n):
                    return True
            elif addr.version == n.version and addr in n:
                return True
        return False

    def matches(self, e: Mapping[str, Any], now: float) -> bool:
        if self.window and now - float(e.get("t", 0)) > self.window:
            return False
        if self.antennas is not None and e.get("a") not in self.antennas:
            return False
        if e.get("k") not in self.kinds or (e.get("p") or "tcp") not in self.protos:
            return False
        if self.one_line and e.get("rep"):
            return False
        listed = bool(e.get("i"))
        if self.ioc == "yes" and not listed or self.ioc == "no" and listed:
            return False
        if self.ioc == "yes" and self.feeds and not set(e["i"]) & self.feeds:
            return False
        if self.min_score and (e.get("sc") or 0) < self.min_score:
            return False
        if self.research == "hide" and e.get("rs") or self.research == "only" and not e.get("rs"):
            return False
        if (self.network == "cloud" and not e.get("cl") or self.network == "nocloud" and e.get("cl")
                or self.network == "tor" and not e.get("tor")):
            return False
        if self.ports or self.noports:
            ports = self.ports_of(e)
            if self.ports and not any(lo <= p <= hi for p in ports for lo, hi in self.ports):
                return False
            if self.noports and ports and all(
                    any(lo <= p <= hi for lo, hi in self.noports) for p in ports):
                return False
        ip = str(e.get("ip", ""))
        if self.src and not self._in_nets(ip, self.src):
            return False
        if self.nosrc and self._in_nets(ip, self.nosrc):
            return False
        geo = e.get("g") or {}
        if self.cc and geo.get("cc") not in self.cc or self.nocc and geo.get("cc") in self.nocc:
            return False
        if self.asn and geo.get("asn") not in self.asn:
            return False
        if self.noasn and geo.get("asn") in self.noasn:
            return False
        if self.data and e.get("k") not in ("payload", "decoy", "session"):
            return False
        if self.exploit is not None and not self._exploit_ok(e.get("ex") or ()):
            return False
        if self.label is not None:
            label = self.labels.get(ip, "").lower()
            if self.label == "*" and not label or self.label == "-" and label:
                return False
            if self.label not in ("*", "-") and label != self.label:
                return False
        if self.text or self.regex:
            blob = (str(e.get("x", "")) + " "
                    + json.dumps(e.get("d") or {}, separators=(",", ":"), ensure_ascii=False)
                    + (" " + json.dumps(e["cr"], ensure_ascii=False) if e.get("cr") else "")
                    ).lower()
            if self.regex is not None and not self.regex.search(blob):
                return False
            if self.text and self.text not in blob:
                return False
        return True

    def _exploit_ok(self, ids) -> bool:
        if not ids:
            return False
        if self.exploit == "any":
            return True
        if self.exploit in ("exploit", "recon"):
            return any((sig := BY_ID.get(i)) is not None and sig.kind == self.exploit
                       for i in ids)
        return self.exploit in ids

    def iter_matching(self, batches: Iterable[list[str]], now: float | None = None):
        """Matching records. Summaries of an antenna that also sends raw records repeat the
        same traffic, so they are left out unless only summaries are asked for (as on the
        page)."""
        now = time.time() if now is None else now
        only_summaries = self.kinds == {"summary"}
        raw: set[str] = set()
        for batch in batches:
            for line in batch:
                e = json.loads(line)
                if e.get("k") != "summary":
                    raw.add(e.get("a"))
                elif e.get("a") in raw and not only_summaries:
                    continue
                if (self.single or self.verdict or self.tag) and e.get("ip") and (
                        not self.window or now - float(e.get("t", 0)) <= self.window):
                    if self.single:
                        self.seen_by.setdefault(e["ip"], set()).add(e.get("a"))
                    if self.verdict or self.tag:
                        tags = self.tags_by.setdefault(e["ip"], set())
                        tags.update(e.get("tg") or ())
                if self.matches(e, now):
                    yield e

    def select(self, batches: Iterable[list[str]], now: float | None = None,
               limit: int = 100_000) -> list[dict]:
        """The last ``limit`` matching records from batches of JSON lines (oldest first)."""
        kept: deque[dict] = deque(maxlen=limit)
        seen: dict[str, set] = {}
        counts: dict[str, int] = {}
        for e in self.iter_matching(batches, now):
            kept.append(e)
            if self.multi:
                seen.setdefault(e["ip"], set()).add(e["a"])
            if self.min_n or self.max_n:
                counts[e["ip"]] = counts.get(e["ip"], 0) + count(e)
        if not self.per_source:
            return list(kept)
        return [e for e in kept if self._keep(e["ip"], seen, counts)]

    def stream(self, batches: Callable[[], Iterable[list[str]]],
               now: float | None = None) -> Iterator[dict]:
        """Every matching record, oldest first, without holding them in memory.

        Filters on whole sources (seen by several antennas, record counts, verdict, tag) need
        to know a source's other records first: then the history is read twice, the first
        time only to count.
        """
        if not self.per_source:
            yield from self.iter_matching(batches(), now)
            return
        seen: dict[str, set] = {}
        counts: dict[str, int] = {}
        for e in self.iter_matching(batches(), now):
            if self.multi:
                seen.setdefault(e["ip"], set()).add(e["a"])
            if self.min_n or self.max_n:
                counts[e["ip"]] = counts.get(e["ip"], 0) + count(e)
        for e in self.iter_matching(batches(), now):
            if self._keep(e["ip"], seen, counts):
                yield e

    def _keep(self, ip: str, seen: dict[str, set], counts: dict[str, int]) -> bool:
        if self.multi and len(seen.get(ip, ())) < 2:
            return False
        if self.single and len(self.seen_by.get(ip, ())) != 1:
            return False
        if self.verdict or self.tag:
            tags = self.tags_by.get(ip, set())
            if self.tag and not any(t == self.tag or t.startswith(self.tag + ":")
                                    for t in tags):
                return False
            if self.verdict and verdict(tags) != self.verdict:
                return False
        n = counts.get(ip, 0)
        if self.min_n and n < self.min_n:
            return False
        return not (self.max_n and n > self.max_n)

    def sources(self, batches: Iterable[list[str]], now: float | None = None) -> dict[str, dict]:
        """Matching sources with their number of records, antennas, lists and last time."""
        out: dict[str, dict] = {}
        for e in self.iter_matching(batches, now):
            s = out.get(e["ip"])
            if s is None:
                s = out[e["ip"]] = {"n": 0, "a": set(), "i": set(), "t": 0.0}
            s["n"] += count(e)
            s["a"].add(e["a"])
            s["i"].update(e.get("i") or ())
            s["t"] = max(s["t"], float(e.get("t", 0)))
        if self.per_source:
            out = {ip: s for ip, s in out.items()
                   if self._keep(ip, {ip: s["a"]}, {ip: s["n"]})}
        return out
