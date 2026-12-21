"""Actors: sources ranked by what they did, and the groups they belong to.

The live list is about records; an investigation is about who. This module ranks *actors*
three ways and builds a dossier for any of them:

- **single addresses**, by an offender score;
- **campaigns**: sources tied together by the distinctive patterns they share (the same
  exploit, download server, wordlist, commands, bot variant…), as in Analysis → Campaigns;
- **organisations**: the network (AS) that sends, or the research scanner that declares itself.

The **offender score** is written by hand and explained in the dossier. It rewards what costs a
defender something (exploits, a working shell, downloads, bot families, logins with many
passwords), then breadth (ports), persistence (hours active, days seen in the long memory) and
volume, each with a ceiling so that one dimension cannot hide the others. Declared research
scanners keep a fifth of it unless they did something aggressive.
"""

from __future__ import annotations

import math
import time
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from . import attack
from .correlate import CAMPAIGN_KINDS, TIMES, Analysis, Correlator, Source
from .filters import Filters
from .intel import device_families
from .tags import describe, drop_generic_actor, intent, verdict
from .tracked import ANCHOR_KINDS

VERDICT_RANK = {"malicious": 3, "suspicious": 2, "unknown": 1, "benign": 0}
MAX_MEMBERS = 200  # addresses an actor row carries, for the dossier
STRONG_KINDS = frozenset({"host", "commands", "variant", "wordlist", "dropper"})


def score_parts(s: Source, days: int = 0) -> dict[str, float]:
    """The offender score of one source, by part."""
    parts: Counter = Counter()
    exploits = probes = 0
    for tag in s.tags:
        family, _, rest = tag.partition(":")
        if family == "exploit" and exploits < 3:
            exploits += 1
            parts["exploits"] += 10
        elif family == "family":
            parts["bot family"] += 8
        elif family == "technique":
            parts["techniques"] += 3
        elif family == "probe" and probes < 5:
            probes += 1
            parts["probes"] += 1
        elif tag in ("activity:shell", "activity:dropper"):
            parts["shell and downloads"] += 8
        elif tag == "activity:login":
            parts["logins"] += 3
        elif tag == "activity:payload":
            parts["data sent"] += 1
    if s.creds:
        parts["logins"] += min(len(s.creds), 50) / 5
    ports = len(s.ports) + s.ports_other
    if ports:
        parts["ports"] += math.sqrt(min(ports, 1000)) / 3
    if s.n:
        parts["records"] += math.log10(s.n + 1) * 2
    aggressive = any(intent(t) == "malicious" for t in s.tags)
    if s.feeds and not (s.research and not aggressive):
        # A declared scanner that did nothing aggressive gets no IoC-list points: feeds such
        # as ipsum include scanners by their nature, so the listing says nothing new about it.
        parts["IoC lists"] += 2
    span_h = max(0.0, s.last - s.first) / 3600
    if span_h:
        parts["hours active"] += min(span_h, 48) / 8
    if days > 1:
        parts["days seen"] += min(days, 30) / 3
    if s.research and not aggressive:
        for k in parts:
            parts[k] *= 0.2
    return {k: round(v, 1) for k, v in parts.most_common() if v >= 0.05}


def score(s: Source, days: int = 0) -> float:
    return round(sum(score_parts(s, days).values()), 1)


def source_verdict(s: Source) -> str:
    return verdict(s.tags, s.research, bool(s.feeds))


def worst(verdicts: Iterable[str]) -> str:
    return max(verdicts, key=lambda v: VERDICT_RANK.get(v, 1), default="unknown")


class Actors:
    def __init__(self, corr: Correlator) -> None:
        self.corr = corr

    def _alive(self, window_s: float, now: float | None = None,
               filters: Filters | None = None) -> list[Source]:
        now = time.time() if now is None else now
        cutoff = now - window_s if window_s else 0.0
        alive = [s for s in self.corr.sources.values() if s.last >= cutoff]
        if filters is not None:
            alive = [s for s in alive if source_matches(filters, s)]
        return alive

    def _row(self, kind: str, key: str, name: str, members: list[Source],
             days: dict[str, int], extra: dict[str, Any] | None = None) -> dict[str, Any]:
        scored = sorted(((score(s, days.get(s.ip, 0)), s) for s in members),
                        key=lambda x: -x[0])
        # The busiest member counts in full, the others half: ten addresses doing the same
        # thing are one actor with more reach, not ten times the threat.
        total = scored[0][0] + sum(x for x, _ in scored[1:]) / 2 if scored else 0.0
        tags: Counter = Counter()
        techniques: Counter = Counter()
        countries: Counter = Counter()
        for _, s in scored:
            tags.update(set(s.tags))
            techniques.update(set(attack.techniques(s.tags, "syn")))
            if s.cc:
                countries[s.cc] += 1
        notable = [t for t, _ in tags.most_common()
                   if t.split(":", 1)[0] in ("exploit", "family", "technique")
                   or t in ("activity:shell", "activity:dropper", "activity:login")][:5]
        return {
            "id": f"{kind}:{key}", "kind": kind, "name": name,
            "ips": len(members), "members": [s.ip for _, s in scored[:MAX_MEMBERS]],
            "records": sum(s.n for s in members),
            "first": min(s.first for s in members), "last": max(s.last for s in members),
            "score": round(total, 1), "verdict": worst(source_verdict(s) for s in members),
            "listed": sum(1 for s in members if s.feeds),
            "research": next((s.research for s in members if s.research), None),
            "countries": [c for c, _ in countries.most_common(3)],
            "techniques": [t for t, _ in techniques.most_common(6)],
            "tags": [describe(t)["name"] for t in notable],
            "days": max((days.get(s.ip, 0) for s in members), default=0),
            **(extra or {}),
        }

    def by_source(self, window_s: float, days: dict[str, int], limit: int = 100,
                  now: float | None = None, filters: Filters | None = None
                  ) -> list[dict[str, Any]]:
        sources = self._alive(window_s, now, filters)
        rows = []
        # Score everything (cheap), build rows only for the best.
        best = sorted(sources, key=lambda s: -score(s, days.get(s.ip, 0)))[:limit]
        for s in best:
            name = s.ip
            rows.append(self._row("ip", s.ip, name, [s], days,
                                  {"org": s.org, "asn": s.asn, "cc": s.cc}))
        return rows

    def by_org(self, window_s: float, days: dict[str, int], limit: int = 100,
               now: float | None = None, filters: Filters | None = None
               ) -> list[dict[str, Any]]:
        groups: dict[str, list[Source]] = defaultdict(list)
        names: dict[str, str] = {}
        for s in self._alive(window_s, now, filters):
            if s.research:
                key = f"rs-{s.research}"
                names[key] = f"{s.research} (research scanner)"
            elif s.asn:
                key = f"as-{s.asn}"
                names[key] = f"AS{s.asn} {s.org or ''}".strip()
            else:
                continue
            groups[key].append(s)
        rows = [self._row("org", key, names[key], members, days,
                          {"asn": members[0].asn if key.startswith("as-") else None})
                for key, members in groups.items()]
        rows.sort(key=lambda r: -r["score"])
        return rows[:limit]

    def campaign_input(self, window_s: float, now: float | None = None) -> list[tuple]:
        """Pattern memberships for grouping. Two shared patterns tie two sources, but one is
        enough for the kinds that name an actor by themselves: the same download server, the
        same shell commands or bot variant, the same wordlist opening. Those count twice. A
        single credential (a VNC password, a user/password pair) counts twice too when it is
        not one the whole Internet tries: two sources that recovered the same uncommon password
        are almost certainly the same campaign, even when they share nothing else that counts."""
        out = []
        for pid, kind, label, members in Analysis(self.corr).campaign_input(window_s, now):
            out.append((pid, kind, label, members))
            if kind in STRONG_KINDS or (kind == "cred" and not self.corr.common(len(members))):
                out.append((pid, kind, label, members))
        # Sources that share a TCP fingerprint and started within seconds of each other were
        # launched together: a strong tie on its own.
        for pid, members in self.corr.cohorts():
            if len(members) >= 2:
                entry = (f"cohort:{pid}", "cohort", "started together", members)
                out.append(entry)
                out.append(entry)
        return out

    def by_campaign(self, groups: list[dict[str, Any]], days: dict[str, int],
                    limit: int = 100) -> list[dict[str, Any]]:
        rows = []
        for g in groups:
            members = [self.corr.sources[ip] for ip in g["members"] if ip in self.corr.sources]
            if len(members) < 2:
                continue
            patterns = list({p["id"]: p for p in g["patterns"]}.values())
            top = patterns[0] if patterns else None
            name = top["label"] if top else "campaign"
            key = min(s.ip for s in members)
            rows.append(self._row("campaign", key, name[:120], members, days,
                                  {"patterns": patterns[:5]}))
        rows.sort(key=lambda r: -r["score"])
        return rows[:limit]

    # -- dossier ----------------------------------------------------------------------------

    def dossier(self, ips: list[str], days: dict[str, int],
                window_s: float = 0, now: float | None = None) -> dict[str, Any] | None:
        members = [self.corr.sources[ip] for ip in dict.fromkeys(ips)
                   if ip in self.corr.sources]
        if not members:
            return None
        now = time.time() if now is None else now
        member_rows = []
        kinds: Counter = Counter()
        ports: Counter = Counter()
        countries: Counter = Counter()
        networks: Counter = Counter()
        org_names: dict[int, str] = {}
        antennas: set[str] = set()
        tag_members: Counter = Counter()
        tech_members: Counter = Counter()
        creds: Counter = Counter()
        cred_members: Counter = Counter()
        blind = 0
        pattern_members: Counter = Counter()
        hours: Counter = Counter()
        services: Counter = Counter()
        parts_total: Counter = Counter()
        for s in members:
            d = days.get(s.ip, 0)
            parts = score_parts(s, d)
            parts_total.update(parts)
            techs = attack.techniques(s.tags, "syn")
            member_rows.append({
                "ip": s.ip, "cc": s.cc, "country": s.country, "asn": s.asn, "org": s.org,
                "n": s.n, "first": s.first, "last": s.last, "score": round(sum(parts.values()), 1),
                "verdict": source_verdict(s), "listed": list(s.feeds), "research": s.research,
                "days": d, "techniques": techs,
                "ports": len(s.ports) + s.ports_other,
            })
            kinds.update(s.kinds)
            ports.update(s.ports)
            if s.cc:
                countries[s.cc] += 1
            if s.asn:
                networks[s.asn] += 1
                org_names[s.asn] = s.org or ""
            antennas |= s.antennas
            tag_members.update(set(s.tags))
            tech_members.update(set(techs))
            for (user, password), n in s.creds.items():
                creds[(user, password)] += n
            for pair in s.creds:
                cred_members[pair] += 1
            blind += s.blind_creds
            pattern_members.update(s.patterns)
            services.update(s.services)
            for t in s.times:
                hours[int(t // 3600)] += 1
        member_rows.sort(key=lambda r: -r["score"])
        patterns = []
        for pid, n in pattern_members.most_common():
            p = self.corr.patterns.get(pid)
            if p is None or p.kind not in CAMPAIGN_KINDS + ("tcp", "client"):
                continue
            in_all = len(p.members & self.corr.sources.keys())
            common = self.corr.common(len(p.members))
            # Could this pattern recognise the actor later? Only kinds that say who sent
            # something, not shared by most of the Internet, and mostly this actor's.
            anchor = p.kind in ANCHOR_KINDS and not common
            patterns.append({"id": pid, "kind": p.kind, "label": p.label, "members": n,
                             "sources": in_all, "common": common, "anchor": anchor,
                             "suggested": anchor and n >= 1 and in_all <= 3 * len(members) + 5})
            if len(patterns) >= 40:
                break
        by_kind = defaultdict(list)
        for p in patterns:
            by_kind[p["kind"]].append(p["label"])
        techniques = []
        for tid, n in tech_members.most_common():
            techniques.append({**attack.describe(tid), "members": n})
        tactic_order = ["Reconnaissance", "Resource Development", "Initial Access", "Execution",
                        "Persistence", "Defense Evasion", "Credential Access", "Discovery",
                        "Command and Control", "Impact"]
        techniques.sort(key=lambda t: (tactic_order.index(t["tactic"])
                                       if t["tactic"] in tactic_order else 99, -t["members"]))
        return {
            "members": member_rows,
            "ips": len(members),
            "records": sum(s.n for s in members),
            "first": min(s.first for s in members), "last": max(s.last for s in members),
            "verdict": worst(r["verdict"] for r in member_rows),
            "score": round(member_rows[0]["score"]
                           + sum(r["score"] for r in member_rows[1:]) / 2, 1),
            "score_parts": [[k, round(v, 1)] for k, v in parts_total.most_common()],
            "kinds": dict(kinds.most_common()),
            "ports": [[p, n] for p, n in ports.most_common(25)],
            "countries": [[c, n] for c, n in countries.most_common(10)],
            "networks": [[a, org_names.get(a, ""), n] for a, n in networks.most_common(10)],
            "antennas": sorted(antennas),
            "services": dict(services.most_common(10)),
            "tags": [{**describe(t), "members": n} for t, n in tag_members.most_common(30)
                     if t in set(drop_generic_actor(tag_members))],
            "techniques": techniques,
            "credentials": [[u, p, n] for (u, p), n in creds.most_common(30)],
            "targets": device_families(creds),
            "credentials_total": len(creds),
            # Credentials more than one member tried: when several addresses recover the same
            # password, that shared secret is the campaign's signature. [user, password,
            # members, tries].
            "shared_credentials": [[u, p, m, creds[(u, p)]]
                                   for (u, p), m in cred_members.most_common()
                                   if m >= 2][:20],
            # Login attempts the decoy saw but whose secret it could not read (a VNC password
            # it could not recover): one credential line would hide how many there were.
            "credentials_unknown": blind,
            "patterns": patterns,
            "exploits": [t["name"] for t in (describe(x) for x, _ in tag_members.most_common())
                         if t["family"] == "exploit"],
            "hosts": by_kind.get("host", [])[:20],
            "commands": (by_kind.get("variant", []) + by_kind.get("commands", []))[:10],
            "hours": [[h * 3600, n] for h, n in sorted(hours.items())],
            # The hourly counts come from a ring of the last TIMES records per address, so for
            # a busy source they cover only a recent window, not first_seen..last_seen.
            "hours_from": (min(s.times[0] for s in members if s.times)
                           if any(s.times for s in members) else None),
            "hours_partial": any(len(s.times) >= TIMES for s in members),
            "window_s": window_s, "now": now,
        }


def merge_servers(corr: Correlator, ips: list[str],
                  remembered: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The servers an actor's addresses pointed to, oldest first: how a campaign moved from one
    download server to the next. ``remembered`` is what the long memory has (may be empty)."""
    rows = {pid: {**r, "members": set(r["members"])} for pid, r in remembered.items()}
    mine = set(ips)
    for ip in mine:
        s = corr.sources.get(ip)
        for pid in s.patterns if s is not None else ():
            p = corr.patterns.get(pid)
            if p is None or p.kind != "host":
                continue
            row = rows.setdefault(pid, {"id": pid, "host": p.key, "first": p.first,
                                        "last": p.last, "members": set(), "peak": 0,
                                        "records": 0, "days": 1})
            row["first"], row["last"] = min(row["first"], p.first), max(row["last"], p.last)
            row["members"].add(ip)
            row["peak"] = max(row["peak"], len(p.members))
            row["records"] = max(row["records"], p.n)
    out = [{**r, "members": len(r["members"])} for r in rows.values()]
    out.sort(key=lambda r: (r["first"], r["host"]))
    return out


def source_matches(f: Filters, s: Source) -> bool:
    """Whether a source passes the filters that make sense for a whole source (the ones the
    Actors tab honours). Record-only filters (kind, protocol, free text, payload) are left out:
    an actor is judged over all its traffic, not one record."""
    if f.src and not f._in_nets(s.ip, f.src):
        return False
    if f.nosrc and f._in_nets(s.ip, f.nosrc):
        return False
    if f.cc and s.cc not in f.cc or f.nocc and s.cc in f.nocc:
        return False
    if f.asn and s.asn not in f.asn or f.noasn and s.asn in f.noasn:
        return False
    listed = bool(s.feeds)
    if f.ioc == "yes" and not listed or f.ioc == "no" and listed:
        return False
    if f.ioc == "yes" and f.feeds and not set(s.feeds) & f.feeds:
        return False
    if f.min_score and (s.score or 0) < f.min_score:
        return False
    if f.research == "hide" and s.research or f.research == "only" and not s.research:
        return False
    if f.antennas is not None and not (s.antennas & f.antennas):
        return False
    if f.min_n and s.n < f.min_n or f.max_n and s.n > f.max_n:
        return False
    if f.ports or f.noports:
        ports = set(s.ports)
        if f.ports and not any(lo <= p <= hi for p in ports for lo, hi in f.ports):
            return False
        if f.noports and ports and all(
                any(lo <= p <= hi for lo, hi in f.noports) for p in ports):
            return False
    if f.verdict and source_verdict(s) != f.verdict:
        return False
    return not (f.tag and not any(t == f.tag or t.startswith(f.tag + ":") for t in s.tags))
