"""How much a record deserves a look: a level from 0 to 3 and the reasons for it.

The live list shows hundreds of records a minute, most of them SYNs from scanners everybody
knows. This gives each record a level from what the console already knows when it arrives, so
the page can dim the noise and point at what stands out. The reasons are short codes the page
turns into icons and a sentence:

- ``new``: a source the long memory has never seen before (first ten minutes);
- ``back:N``: a source back after N days away;
- ``exploit:<id>``, ``probe:<id>``, ``kev``: a known exploit or probe, and whether its CVE is
  in CISA's catalogue;
- ``login``, ``shell``, ``dropper``, ``targeted``: logins, a shell session, a download-and-run,
  a password made for this antenna;
- ``newpattern:<kind>``: the record starts a pattern never seen before;
- ``group:N``: it shares a distinctive pattern (exploit, server, commands...) with N sources;
- ``family:<id>``: a bot family recognised from its commands (families.py);
- ``tool:<id>``: a tool less common than the usual mass scanners;
- ``held:S``: a client that stayed S seconds in a tarpit (a minute or more);
- ``again:N``: a source back in a tarpit for the Nth time in an hour;
- ``noise``: a declared research scanner sending SYNs;
- ``backscatter:reflection|spoofed``: an answer to a packet the antenna never sent
  (backscatter.py).
"""

from __future__ import annotations

from typing import Any

from .intel import BY_ID

COMMON_TOOLS = frozenset({"tool:masscan-like", "tool:crafted", "tool:nmap-syn", "tool:zgrab",
                          "tool:go", "tool:python", "tool:curl"})
DISTINCTIVE = frozenset({"exploit", "host", "commands", "variant", "marker", "multi",
                         "wordlist", "http", "tls", "dropper"})
NEW_PATTERN_KINDS = frozenset({"exploit", "host", "commands", "variant", "marker", "payload",
                               "tls", "http", "wordlist", "decoy"})
NEW_SOURCE_S = 600
HELD_S = 60  # a scanner that waits a minute for a banner is a patient one
HELD_LONG_S = 600
AGAIN_N = 3  # tarpit visits in an hour


def level(points: int) -> int:
    if points <= 0:
        return 0
    if points <= 2:
        return 1
    if points <= 4:
        return 2
    return 3


def assess(e: dict[str, Any], *, first_seen: float | None = None, last_day: int | None = None,
           memory_since: float | None = None, new_patterns: list[tuple[str, str]] = (),
           groups: list[tuple[str, int]] = (), kev: Any = None,
           targeted: bool = False, tarpit_visits: int = 0,
           repeat: bool = False) -> tuple[int, list[str]]:
    """The level (0–3) of one enriched record and the reasons."""
    t = float(e.get("t") or 0)
    points = 0
    why: list[str] = []
    kind = e.get("k")
    # Newness means something only once the memory goes back further than a day.
    if memory_since is not None and t - memory_since > 86400:
        if first_seen is None or t - first_seen < NEW_SOURCE_S:
            points += 1
            why.append("new")
        elif last_day is not None and int(t // 86400) - last_day >= 3:
            points += 1
            why.append(f"back:{int(t // 86400) - last_day}")
    exploit = False
    for sid in e.get("ex") or ():
        sig = BY_ID.get(sid)
        if sig is None:
            continue
        if sig.kind == "exploit" and not exploit:
            exploit = True
            points += 2
            why.append(f"exploit:{sid}")
            if kev is not None and any(kev.get(c) for c in sig.cves):
                points += 1
                why.append("kev")
        elif sig.kind != "exploit" and not any(w.startswith("probe:") for w in why):
            points += 1
            why.append(f"probe:{sid}")
    if e.get("cr"):
        points += 2
        why.append("login")
    bs = (e.get("bs") or {}).get("type")
    if bs in ("reflection", "spoofed"):
        # Not the source's doing, but news about this antenna: someone uses its address.
        points += 3
        why.append(f"backscatter:{bs}")
    if kind == "session" and (e.get("d") or {}).get("commands"):
        if repeat:
            why.append("repeat")  # same session seen before from this source: don't raise it again
        else:
            points += 2
            why.append("shell")
    if (e.get("ix") or {}).get("dropper") and not repeat:
        points += 2
        why.append("dropper")
    if targeted:
        points += 3
        why.append("targeted")
    for _pid, pkind in new_patterns:
        if pkind in NEW_PATTERN_KINDS:
            points += 2
            why.append(f"newpattern:{pkind}")
            break
    biggest = max((n for pkind, n in groups if pkind in DISTINCTIVE), default=0)
    if biggest >= 3:
        points += 1
        why.append(f"group:{biggest}")
    fam = next((t for t, _ in e.get("fm") or () if t.startswith("family:")), None)
    if fam:
        points += 1
        why.append(fam)
    rare = [t for t in e.get("tg") or () if t.startswith("tool:") and t not in COMMON_TOOLS]
    if rare:
        points += 1
        why.append(rare[0])
    if kind == "tarpit_exit":
        held = float((e.get("d") or {}).get("duration_s") or 0)
        if held >= HELD_S:
            points += 2 if held >= HELD_LONG_S else 1
            why.append(f"held:{int(held)}")
    if kind == "tarpit_enter" and tarpit_visits >= AGAIN_N:
        points += 1
        why.append(f"again:{tarpit_visits}")
    if e.get("rs") and kind == "syn":
        points -= 2
        why.append("noise")
    return level(points), why
