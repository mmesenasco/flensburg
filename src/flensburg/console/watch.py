"""Watched addresses: a critical alert as soon as one of them shows up as a source.

Entries are single addresses or networks (CIDR), with a note saying why they are watched:
an address that attacked you before, a network of a customer, a researcher's scanner you want
to see. They come from two places:

- ``watch`` in the configuration (fixed, for addresses that should always be watched);
- the page (*Investigate → Watchlist*, or *Watch this source* in a profile), kept in the
  console's database.

Every record from a watched source is marked (``wl``) and gets the top interest level. The
first record of a watched source raises a critical alert, then at most one every
``alerts.watch_repeat_min`` minutes while it keeps coming, with how many records it sent
meanwhile. Critical alerts can also be posted to webhooks (``alerts.webhooks``), for example
Home Assistant or ntfy.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass
from typing import Any

MAX_ENTRIES = 500
NOTE_MAX = 120
NOTE_OK = re.compile(r"[^\x00-\x1f\x7f]*")


@dataclass
class Entry:
    address: str  # normalised: an address, or a network in CIDR form
    note: str
    added: float
    fixed: bool = False  # from the configuration, not removable from the page


def normalise(text: str) -> str:
    """The canonical form of an address or network; ValueError if it is neither."""
    text = text.strip()
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        if net.num_addresses == 1:
            return str(net.network_address)
        if net.prefixlen < (8 if net.version == 4 else 16):
            raise ValueError("network too large to watch")
        return str(net)
    return str(ipaddress.ip_address(text))


def check_note(note: str) -> str:
    note = note.strip()
    if len(note) > NOTE_MAX or not NOTE_OK.fullmatch(note):
        raise ValueError(f"notes: at most {NOTE_MAX} characters on one line")
    return note


class Watchlist:
    def __init__(self, repeat_s: float = 600) -> None:
        self.repeat_s = repeat_s
        self.entries: dict[str, Entry] = {}
        self.exact: dict[str, Entry] = {}
        self.networks: list[tuple[Any, Entry]] = []
        # Per source: when the last alert went out, and records since.
        self.alerted: dict[str, tuple[float, int]] = {}
        self.last_seen: dict[str, tuple[float, str]] = {}  # entry address -> (t, source)
        self.hits: dict[str, int] = {}  # entry address -> records since the console started

    def load(self, entries: list[Entry]) -> None:
        self.entries = {e.address: e for e in entries}
        self._index()

    def _index(self) -> None:
        self.exact = {a: e for a, e in self.entries.items() if "/" not in a}
        self.networks = [(ipaddress.ip_network(a), e) for a, e in self.entries.items()
                         if "/" in a]

    def add(self, address: str, note: str, fixed: bool = False) -> Entry:
        address = normalise(address)
        note = check_note(note)
        if address not in self.entries and len(self.entries) >= MAX_ENTRIES:
            raise ValueError(f"at most {MAX_ENTRIES} watched addresses")
        old = self.entries.get(address)
        if old is not None and old.fixed and not fixed:
            raise ValueError("this address is watched in the configuration")
        entry = Entry(address, note, old.added if old else time.time(), fixed)
        self.entries[address] = entry
        self._index()
        return entry

    def remove(self, address: str) -> bool:
        address = normalise(address)
        entry = self.entries.get(address)
        if entry is None or entry.fixed:
            return False
        del self.entries[address]
        self._index()
        return True

    def match(self, ip: str) -> Entry | None:
        if not self.entries or not ip:
            return None
        found = self.exact.get(ip)
        if found is not None or not self.networks:
            return found
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, entry in self.networks:
            if addr.version == net.version and addr in net:
                return entry
        return None

    def observe(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Mark a record of a watched source; return the alert to raise, if it is time."""
        entry = self.match(event.get("ip") or "")
        if entry is None:
            return None
        ip = event["ip"]
        t = float(event.get("t") or time.time())
        event["wl"] = entry.note or entry.address
        self.last_seen[entry.address] = (t, ip)
        self.hits[entry.address] = self.hits.get(entry.address, 0) + 1
        last, since = self.alerted.get(ip, (0.0, 0))
        if t - last < self.repeat_s:
            self.alerted[ip] = (last, since + 1)
            return None
        self.alerted[ip] = (t, 0)
        if len(self.alerted) > 10_000:
            cutoff = t - self.repeat_s
            self.alerted = {k: v for k, v in self.alerted.items() if v[0] > cutoff}
        g = event.get("g") or {}
        where = " · ".join(x for x in (g.get("country") or g.get("cc"),
                                       g.get("org")) if x)
        what = f"{event.get('k')}" + (f" on port {event['dp']}" if "dp" in event else "")
        more = f" · {since} more records since the last alert" if since else ""
        via = "" if entry.address == ip else f" (in {entry.address})"
        return {"type": "watched", "level": "critical", "ip": ip,
                "title": f"Watched address {ip}{via} is here",
                "detail": " · ".join(x for x in (entry.note, what, where, event.get("x"))
                                     if x)[:300] + more}

    def listing(self) -> list[dict[str, Any]]:
        out = []
        for a, e in sorted(self.entries.items(), key=lambda kv: -kv[1].added):
            seen = self.last_seen.get(a)
            out.append({"address": a, "note": e.note, "added": e.added, "fixed": e.fixed,
                        "records": self.hits.get(a, 0),
                        "last_seen": seen[0] if seen else None,
                        "last_source": seen[1] if seen else None})
        return out
