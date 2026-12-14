"""What the passwords scanners try say about where their lists come from.

Three readings:
- the shape of each password (length, kinds of characters, empty, the same as the user name),
  which tells a factory default ("admin", "1234") from a dictionary of human passwords;
- passwords that contain this antenna's own name, address or host name: someone looked at
  this host before trying, the list was made for it;
- how often each password appears in breaches, from Have I Been Pwned's Pwned Passwords. Only
  the first five characters of the password's SHA-1 hash leave the console (k-anonymity): the
  service answers with every hash that starts with them, and the match is made here.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from collections import Counter, OrderedDict
from typing import Any

import aiohttp

PWNED_RANGE = "https://api.pwnedpasswords.com/range/{prefix}"
LENGTHS = ((0, "empty"), (4, "1–4"), (6, "5–6"), (8, "7–8"), (12, "9–12"), (10**9, "13+"))
GENERIC_LABELS = {"host", "static", "server", "client", "vps", "cloud", "customer", "ip",
                  "dynamic", "pool", "dsl", "cable", "fiber", "broadband", "net", "com", "org",
                  "www", "mail", "default", "localhost"}


def shape(password: str, user: str | None = None) -> str:
    if password == "":
        return "empty"
    if user is not None and password == user:
        return "same as the user name"
    if password.isdigit():
        return "digits only"
    if password.isalpha():
        return "lowercase letters" if password.islower() else "letters"
    if password.isalnum():
        return "letters and digits"
    return "with symbols"


def length_bucket(password: str) -> str:
    return next(label for limit, label in LENGTHS if len(password) <= limit)


def antenna_tokens(names: list[str], addresses: list[str], hostnames: list[str]) -> list[str]:
    """Strings that would only be in a password made for this host."""
    tokens: set[str] = set()
    for name in names:
        for part in re.split(r"[^a-z0-9]+", name.lower()):
            if len(part) >= 5 and not part.isdigit():
                tokens.add(part)
    for ip in addresses:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        tokens.add(str(addr))
        if addr.version == 4:
            tokens.add(str(addr).replace(".", ""))
    for host in hostnames:
        for label in host.lower().strip(".").split("."):
            for part in {label, *label.split("-")}:
                if len(part) >= 5 and part not in GENERIC_LABELS and not part.isdigit():
                    tokens.add(part)
    return sorted(tokens)


def targeted(password: str, tokens: list[str]) -> str | None:
    low = password.lower()
    return next((t for t in tokens if t in low), None)


def analyse(creds: list[tuple[str | None, str | None, int, int]],
            tokens: list[str]) -> dict[str, Any]:
    """``creds``: (user, password, sources, attempts) for each pair seen."""
    shapes: Counter = Counter()
    lengths: Counter = Counter()
    passwords: dict[str, list[int]] = {}
    aimed = []
    for user, password, sources, attempts in creds:
        if password is None:
            continue
        shapes[shape(password, user)] += attempts
        lengths[length_bucket(password)] += attempts
        row = passwords.setdefault(password, [0, 0])
        row[0] += sources
        row[1] += attempts
        hit = targeted(password, tokens)
        if hit:
            aimed.append({"user": user, "password": password, "token": hit,
                          "sources": sources, "attempts": attempts})
    total = sum(shapes.values())
    return {"attempts": total, "distinct": len(passwords),
            "shapes": shapes.most_common(),
            "lengths": [[label, lengths.get(label, 0)] for _, label in LENGTHS],
            "targeted": sorted(aimed, key=lambda r: -r["sources"])[:50],
            "tokens": tokens,
            "top": sorted(([p, s, n] for p, (s, n) in passwords.items()),
                          key=lambda r: (-r[1], -r[2]))[:60]}


class PwnedPasswords:
    """Breach counts from Have I Been Pwned's range API, cached per hash prefix."""

    def __init__(self, enabled: bool = True, cache_size: int = 4096,
                 per_minute: int = 120) -> None:
        self.enabled = enabled
        self.cache: OrderedDict[str, tuple[float, dict[str, int]]] = OrderedDict()
        self.cache_size = cache_size
        self.per_minute = per_minute
        self.calls: list[float] = []
        self.error: str | None = None

    async def _range(self, session: aiohttp.ClientSession, prefix: str) -> dict[str, int] | None:
        now = time.time()
        hit = self.cache.get(prefix)
        if hit is not None and now - hit[0] < 7 * 86400:
            return hit[1]
        self.calls = [t for t in self.calls if now - t < 60]
        if len(self.calls) >= self.per_minute:
            return None
        self.calls.append(now)
        async with session.get(PWNED_RANGE.format(prefix=prefix),
                               headers={"Add-Padding": "true",
                                        "User-Agent": "flensburg-console"},
                               timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status}")
            text = await resp.text()
        counts = {}
        for line in text.splitlines():
            suffix, _, n = line.strip().partition(":")
            if n.isdigit() and int(n) > 0:  # padding lines have a count of 0
                counts[suffix.upper()] = int(n)
        self.cache[prefix] = (now, counts)
        if len(self.cache) > self.cache_size:
            self.cache.popitem(last=False)
        return counts

    async def counts(self, session: aiohttp.ClientSession,
                     passwords: list[str]) -> dict[str, int | None]:
        """How many times each password appears in breaches (None: not checked)."""
        out: dict[str, int | None] = {}
        if not self.enabled:
            return dict.fromkeys(passwords)
        for pw in passwords:
            digest = hashlib.sha1(pw.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
            try:
                found = await self._range(session, digest[:5])
                self.error = None
            except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
                self.error = str(exc) or exc.__class__.__name__
                found = None
            out[pw] = None if found is None else found.get(digest[5:], 0)
        return out
