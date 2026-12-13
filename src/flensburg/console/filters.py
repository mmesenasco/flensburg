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
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

KINDS = ("syn", "connect", "payload", "decoy", "tarpit_enter", "tarpit_exit", "udp", "summary")
PROTOS = ("tcp", "udp", "mixed")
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
    min_score: int = 0
    multi: bool = False

    @classmethod
    def from_query(cls, q: Mapping[str, str]) -> Filters:
        f = cls()
        try:
            if "w" in q:
                f.window = max(0, int(q["w"]))
            if "sc" in q:
                f.min_score = max(0, int(q["sc"]))
        except ValueError:
            raise FilterError("w and sc are integers") from None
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
        f.research = q.get("rs", "show")
        if f.research not in ("show", "hide", "only"):
            raise FilterError("rs is show, hide or only")
        f.multi = q.get("multi") == "1"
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
        listed = bool(e.get("i"))
        if self.ioc == "yes" and not listed or self.ioc == "no" and listed:
            return False
        if self.ioc == "yes" and self.feeds and not set(e["i"]) & self.feeds:
            return False
        if self.min_score and (e.get("sc") or 0) < self.min_score:
            return False
        if self.research == "hide" and e.get("rs") or self.research == "only" and not e.get("rs"):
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
        if self.data and e.get("k") not in ("payload", "decoy"):
            return False
        if self.text or self.regex:
            blob = (str(e.get("x", "")) + " "
                    + json.dumps(e.get("d") or {}, separators=(",", ":"),
                                 ensure_ascii=False)).lower()
            if self.regex is not None and not self.regex.search(blob):
                return False
            if self.text and self.text not in blob:
                return False
        return True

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
                if self.matches(e, now):
                    yield e

    def select(self, batches: Iterable[list[str]], now: float | None = None,
               limit: int = 100_000) -> list[dict]:
        """The last ``limit`` matching records from batches of JSON lines (oldest first)."""
        kept: deque[dict] = deque(maxlen=limit)
        seen: dict[str, set] = {}
        for e in self.iter_matching(batches, now):
            kept.append(e)
            if self.multi:
                seen.setdefault(e["ip"], set()).add(e["a"])
        if self.multi:
            return [e for e in kept if len(seen[e["ip"]]) > 1]
        return list(kept)

    def sources(self, batches: Iterable[list[str]], now: float | None = None) -> dict[str, dict]:
        """Matching sources with their number of records, antennas, lists and last time."""
        out: dict[str, dict] = {}
        for e in self.iter_matching(batches, now):
            s = out.get(e["ip"])
            if s is None:
                s = out[e["ip"]] = {"n": 0, "a": set(), "i": set(), "t": 0.0}
            s["n"] += 1
            s["a"].add(e["a"])
            s["i"].update(e.get("i") or ())
            s["t"] = max(s["t"], float(e.get("t", 0)))
        if self.multi:
            out = {ip: s for ip, s in out.items() if len(s["a"]) > 1}
        return out
