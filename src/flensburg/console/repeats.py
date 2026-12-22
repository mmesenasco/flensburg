"""Rolls up what one source repeats: the same SYN, shell session or login attempt.

A bot stuck in a loop sends tens of thousands of records that differ only in the time and the
password. The history keeps the first ``history.repeat_keep`` in full; from then on one row an
hour stands for the rest, with how many there were, when, and every login tried. Live view,
counters, alerts and the long memory still see each record: only the storage is rolled up.
"""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from typing import Any

from .correlate import command_servers, command_shape

MAX_KEYS = 10_000  # sessions and logins
MAX_SYN_KEYS = 30_000  # kept apart, so that a flood of SYNs does not push the others out
MAX_CREDS = 300  # distinct logins kept in one row; the rest are only counted
MAX_TIMES = 64
MAX_PAIRS = 300  # VNC challenge/response pairs kept, for a later try with a bigger wordlist
FORGET_S = 86400
SECRET_FIELDS = ("USER", "PASS", "CHALLENGE", "RESPONSE", "LOGIN")


def count(e: dict[str, Any]) -> int:
    """How many records a stored one stands for."""
    rl = e.get("rl")
    return max(1, int(rl.get("n", 1))) if isinstance(rl, dict) else 1


def shape(e: dict[str, Any]) -> str | None:
    """What stays the same between repeats, or None for a record that is always kept."""
    kind, d = e.get("k"), e.get("d") or {}
    if not e.get("ip") or e.get("wl") or "targeted" in (e.get("why") or ()):
        return None
    if kind == "session":
        what: Any = [bool(d.get("logged_in")),
                     [command_shape(str(c)) for c in d.get("commands") or ()],
                     # A new server or a new binary is news: it starts its own count.
                     command_servers(d.get("commands") or ()),
                     sorted(str(x.get("sha256")) for x in d.get("elf") or ()
                            if isinstance(x, dict))]
    elif kind == "decoy" and e.get("cr"):
        logdata = d.get("logdata") if isinstance(d.get("logdata"), dict) else {}
        what = [d.get("module"), d.get("logtype"),
                sorted((str(k), str(v)) for k, v in logdata.items()
                       if not any(s in str(k).upper() for s in SECRET_FIELDS))]
    elif kind == "syn":
        what = [d.get("ttl"), d.get("window"), d.get("tcp_options"), d.get("flags"),
                d.get("port_state")]
    else:
        return None
    body = json.dumps([e["ip"], e.get("a"), e.get("dp"), kind, e.get("ex"), e.get("ci"), what])
    return hashlib.blake2b(body.encode(), digest_size=16).hexdigest()


class Repeats:
    def __init__(self, keep: int) -> None:
        self.keep = keep
        # shape -> [how many seen, time of the last, the row being filled or None]
        self.seen: OrderedDict[str, list[Any]] = OrderedDict()
        self.syns: OrderedDict[str, list[Any]] = OrderedDict()

    def _entry(self, key: str, t: float, syn: bool) -> list[Any]:
        seen, limit = (self.syns, MAX_SYN_KEYS) if syn else (self.seen, MAX_KEYS)
        entry = seen.get(key)
        if entry is None or t - entry[1] > FORGET_S:
            entry = seen[key] = [0, t, None]
        seen.move_to_end(key)
        while len(seen) > limit:
            seen.popitem(last=False)
        entry[1] = max(entry[1], t)
        return entry

    def learn(self, e: dict[str, Any]) -> None:
        """Take in a record from the history, so a restart does not start counting again."""
        key = shape(e) if self.keep else None
        if key is None:
            return
        entry = self._entry(key, float(e["t"]), e.get("k") == "syn")
        entry[0] += count(e)
        if isinstance(e.get("rl"), dict):
            entry[2] = e
            entry[1] = max(entry[1], float(e["rl"].get("last", 0)))

    def roll(self, e: dict[str, Any]) -> dict[str, Any] | None:
        """The row to write in place of this record, or None to store the record itself."""
        key = shape(e) if self.keep else None
        if key is None:
            return None
        t = float(e["t"])
        entry = self._entry(key, t, e.get("k") == "syn")
        entry[0] += 1
        if entry[0] <= self.keep:
            return None
        row = entry[2]
        if row is None or int(float(row["t"]) // 3600) != int(t // 3600):
            row = entry[2] = {**e, "rl": {"n": 0, "first": t, "last": t, "ts": [], "cr": [],
                                          "acc": [], "more": 0}}
            row["rl"]["x"] = e.get("x") or ""
        self._add(row, e, t)
        return row

    @staticmethod
    def _add(row: dict[str, Any], e: dict[str, Any], t: float) -> None:
        rl, d = row["rl"], e.get("d") or {}
        rl["n"] += 1
        rl["rep"] = rl.get("rep", 0) + (1 if e.get("rep") else 0)
        if e.get("ru"):
            rl["ru"] = rl.get("ru", 0) + 1
        rl["last"] = max(rl["last"], t)
        rl["ts"] = [*rl["ts"], round(t - rl["first"], 1)][-MAX_TIMES:]
        if e.get("k") == "syn" and isinstance(e.get("sp"), int):
            rl["sp"] = [*rl.get("sp", []), e["sp"]][-MAX_TIMES:]
        for cred in e.get("cr") or ():
            found = next((c for c in rl["cr"] if c[:3] == list(cred)), None)
            if found is not None:
                found[3] += 1
            elif len(rl["cr"]) < MAX_CREDS:
                rl["cr"].append([*cred, 1])
            else:
                rl["more"] += 1
        acc = d.get("accepted")
        if d.get("logged_in") and isinstance(acc, list | tuple) and len(acc) == 2:
            found = next((c for c in rl["acc"] if c[:2] == list(acc)), None)
            if found is not None:
                found[2] += 1
            elif len(rl["acc"]) < MAX_CREDS:
                rl["acc"].append([*acc, 1])
        if d.get("module") == "vnc" and any(c[2] is None for c in e.get("cr") or ()):
            logdata = {str(k).upper(): v for k, v in (d.get("logdata") or {}).items()}
            pair = [logdata.get("VNC SERVER CHALLENGE"), logdata.get("VNC CLIENT RESPONSE")]
            pairs = rl.setdefault("vnc", [])
            if len(pairs) < MAX_PAIRS and all(isinstance(p, str) for p in pair):
                pairs.append(pair)
        if rl["n"] > 1:
            row["x"] = f"×{rl['n']} alike · {rl['x']}"[:120]
