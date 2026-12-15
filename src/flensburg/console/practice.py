"""Practice: triage cases, daily missions and a logbook, made from the live traffic.

The console already knows what a record is: which exploit, which bot family, whether the CVE is
in CISA's catalogue, whether the source is listed or came back. Practice turns that into
exercises for whoever watches it:

- **Cases.** A record at the top interest level opens a case: a few questions an analyst would
  answer during triage (what is it doing, which family or exploit, is the CVE exploited in the
  wild, is it listed, was it here before, what verdict). The console's own reading is revealed
  after the answers, with explanations. An optional prediction (will it come back within a
  week?) is settled later from the long memory.
- **Missions.** Three a day, picked from templates such as "find a source back after days away"
  or "find a scanner that waited five minutes in the tarpit". The console checks the address
  you give against the records that qualified.
- **Logbook.** One entry a day: how much was heard, the best catch, the longest tarpit hold and
  shell session, what was heard for the first time ever (countries, networks, families,
  exploits, techniques, tools), cases solved and missions done. Streaks count the days in a row
  with practice.

Everything is kept in ``practice.db`` in ``data_dir``, for as long as the console runs: the
entries are small.
"""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import families
from .config import PracticeConfig
from .intel import BY_ID
from .tags import describe, verdict

DAY = 86400
POINTS = 10
MAX_NEW_PER_DAY = 60
MAX_SEEN = 200_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY, t REAL NOT NULL, day INTEGER NOT NULL, ip TEXT NOT NULL,
    status TEXT NOT NULL, event TEXT NOT NULL, questions TEXT NOT NULL, answers TEXT,
    score INTEGER, max INTEGER, predict TEXT, outcome TEXT, solved REAL);
CREATE INDEX IF NOT EXISTS cases_status ON cases (status, day);
CREATE TABLE IF NOT EXISTS missions (
    day INTEGER NOT NULL, mid TEXT NOT NULL, ip TEXT, done REAL,
    PRIMARY KEY (day, mid));
CREATE TABLE IF NOT EXISTS matches (
    day INTEGER NOT NULL, mid TEXT NOT NULL, ip TEXT NOT NULL,
    PRIMARY KEY (day, mid, ip));
CREATE TABLE IF NOT EXISTS logbook (day INTEGER PRIMARY KEY, entry TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen (
    kind TEXT NOT NULL, key TEXT NOT NULL, day INTEGER NOT NULL, ip TEXT,
    PRIMARY KEY (kind, key));
"""

RANKS = ((0, "Trainee"), (100, "Analyst, tier 1"), (400, "Analyst, tier 2"),
         (1000, "Threat hunter"), (2500, "Lead hunter"))


def day_of(t: float) -> int:
    return int(t // DAY)


def why_has(e: dict[str, Any], prefix: str) -> list[str]:
    return [w for w in e.get("why") or () if w == prefix or w.startswith(prefix + ":")]


def why_number(e: dict[str, Any], prefix: str) -> int:
    best = 0
    for w in why_has(e, prefix):
        try:
            best = max(best, int(w.split(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    return best


# -- missions ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class Mission:
    id: str
    title: str
    hint: str
    check: Callable[[dict[str, Any]], bool]


MISSIONS = (
    Mission("back", "Find a source that came back after three or more days away",
            "Look for ↺ in the live list or in Highlights.",
            lambda e: bool(why_has(e, "back"))),
    Mission("family", "Find a bot whose family the console recognised",
            "Shell sessions and download-and-run payloads carry 🧬.",
            lambda e: bool(why_has(e, "family"))),
    Mission("patient", "Find a scanner that waited five minutes or more in a tarpit",
            "The Tarpit tab lists who was held longest; ⏳ marks the records.",
            lambda e: e.get("k") == "tarpit_exit" and why_number(e, "held") >= 300),
    Mission("kev", "Find an exploit for a vulnerability in CISA's KEV catalogue",
            "A red ⚡ marks a known exploit whose CVE is in KEV.",
            lambda e: bool(why_has(e, "kev"))),
    Mission("targeted", "Find a password made for your antenna",
            "🎯 marks a password that contains the antenna's name, address or host name.",
            lambda e: bool(why_has(e, "targeted"))),
    Mission("newpattern", "Find a source that started a pattern never seen before",
            "◆ marks it; the Patterns tab can sort by new.",
            lambda e: bool(why_has(e, "newpattern"))),
    Mission("crowd", "Find a source that shares a distinctive pattern with five or more others",
            "⛓ shows how many share it; open the pattern to see them.",
            lambda e: why_number(e, "group") >= 5),
    Mission("downloader", "Find a shell session that asked for a download",
            "Content tab of a profile with ⌨: the shell notes the addresses it was asked for.",
            lambda e: e.get("k") == "session" and bool((e.get("d") or {}).get("downloads"))),
    Mission("tool", "Find traffic from a tool less common than the usual mass scanners",
            "🛠 marks it; the tag names the tool.",
            lambda e: bool(why_has(e, "tool"))),
    Mission("loyal", "Find a source back in a tarpit three times within an hour",
            "⟳ marks it.",
            lambda e: bool(why_has(e, "again"))),
    Mission("new-country", "Find a source from a country never heard before",
            "The logbook lists the first-ever countries of the day.",
            lambda e: bool(e.get("_new_country"))),
)
MISSION_BY_ID = {m.id: m for m in MISSIONS}


# -- cases ------------------------------------------------------------------------------------

DOING = {
    "shell": "Running commands in a shell",
    "exploit": "Exploiting a known vulnerability",
    "login": "Trying user names and passwords",
    "tarpit": "Stuck waiting in a tarpit",
    "data": "Sending data to a listener",
    "scan": "Only scanning ports",
    "probe": "Probing for a known weakness",
}
VERDICT_TEXT = {
    "malicious": "Malicious: did something aggressive",
    "suspicious": "Suspicious: a declared scanner that did something aggressive",
    "benign": "Benign: a declared research scanner that only looked",
    "unknown": "Unknown: scanning only, intent unclear",
}


def _doing(e: dict[str, Any]) -> str:
    kind = e.get("k")
    if kind == "session" and (e.get("d") or {}).get("commands"):
        return "shell"
    exploits = [BY_ID[s] for s in e.get("ex") or () if s in BY_ID]
    if any(s.kind == "exploit" for s in exploits):
        return "exploit"
    if exploits:
        return "probe"
    if e.get("cr"):
        return "login"
    if kind in ("tarpit_enter", "tarpit_exit"):
        return "tarpit"
    if kind in ("payload", "decoy", "session"):
        return "data"
    return "scan"


def _choice(rng: random.Random, truth: str, pool: list[str], n: int = 4) -> list[str]:
    others = [p for p in dict.fromkeys(pool) if p != truth]
    rng.shuffle(others)
    options = [truth, *others[:n - 1]]
    rng.shuffle(options)
    return options


def make_questions(e: dict[str, Any], seen_before: bool | None, kev: Any,
                   seed: int) -> list[dict[str, Any]]:
    """Triage questions with the console's answers and short explanations."""
    rng = random.Random(seed)  # noqa: S311 - shuffling quiz options
    qs: list[dict[str, Any]] = []
    doing = _doing(e)
    qs.append({"id": "doing", "prompt": "What is this source doing?",
               "options": _choice(rng, DOING[doing], list(DOING.values())),
               "answer": DOING[doing],
               "explain": f"The record is a {e.get('k')} record"
                          + (f" on port {e['dp']}" if "dp" in e else "") + "."})
    fam = next((t for t, _ in e.get("fm") or () if t.startswith("family:")), None)
    exploit = next((BY_ID[s] for s in e.get("ex") or ()
                    if s in BY_ID and BY_ID[s].kind == "exploit"), None)
    if fam:
        rule = families.BY_ID[fam.split(":", 1)[1]]
        pool = [r.name for r in families.RULES if r.kind == "family"]
        evidence = next(ev for t, ev in e["fm"] if t == fam)
        qs.append({"id": "family", "prompt": "Which bot family do its commands point to?",
                   "options": _choice(rng, rule.name, pool), "answer": rule.name,
                   "explain": f"{rule.about} Evidence: “{evidence}”."})
    elif exploit:
        pool = [s.name for s in BY_ID.values() if s.kind == "exploit"]
        qs.append({"id": "exploit", "prompt": "Which exploit is it?",
                   "options": _choice(rng, exploit.name, pool), "answer": exploit.name,
                   "explain": exploit.name + (f" ({', '.join(exploit.cves)})"
                                              if exploit.cves else "") + "."})
    if exploit and exploit.cves and kev is not None:
        cve = exploit.cves[0]
        in_kev = bool(kev.get(cve))
        qs.append({"id": "kev", "prompt": f"Is {cve} in CISA's catalogue of vulnerabilities "
                                          "known to be exploited in the wild (KEV)?",
                   "options": ["Yes", "No"], "answer": "Yes" if in_kev else "No",
                   "explain": "KEV lists vulnerabilities with evidence of real attacks; "
                              "patching them comes first." if in_kev else
                              "Not in KEV: still worth patching, but nobody has reported it "
                              "exploited at scale yet."})
    listed = list(e.get("i") or ())
    qs.append({"id": "listed", "prompt": "Is this address in one of your IoC lists?",
               "options": ["Yes", "No"], "answer": "Yes" if listed else "No",
               "explain": f"Listed in {', '.join(listed)}." if listed else
                          "Not listed: most scanning comes from addresses no list names yet, "
                          "so a clean address proves little."})
    if seen_before is not None:
        qs.append({"id": "seen", "prompt": "Had the console heard this source on an earlier "
                                           "day?",
                   "options": ["Yes", "No"], "answer": "Yes" if seen_before else "No",
                   "explain": "The long memory keeps one line per source per day; the "
                              "profile's Activity tab shows the days."})
    v = verdict(e.get("tg") or (), e.get("rs"), bool(e.get("i")))
    qs.append({"id": "verdict", "prompt": "What verdict would you give it?",
               "options": list(VERDICT_TEXT.values()), "answer": VERDICT_TEXT[v],
               "explain": "Verdicts follow the tags: aggressive tags make a source malicious, "
                          "or suspicious when it is a declared scanner."})
    return qs


# -- the practice itself ----------------------------------------------------------------------

class Practice:
    def __init__(self, cfg: PracticeConfig, data_dir: Path) -> None:
        self.cfg = cfg
        self.path = data_dir / "practice.db"
        self.lock = threading.Lock()
        self.db: sqlite3.Connection | None = None
        self.kev: Any = None
        self.memory: Any = None
        self.day = -1
        self.today: dict[str, Any] = {}
        self.sources: set[str] = set()
        self.countries: set[str] = set()
        self.cased: set[str] = set()
        self.matched: set[tuple[str, str]] = set()
        self.missions: list[str] = []
        self.seen: set[tuple[str, str]] = set()
        self.pending_seen: list[tuple[str, str, int, str]] = []

    # -- storage ------------------------------------------------------------------------------

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        for kind, key in self.db.execute("SELECT kind, key FROM seen LIMIT ?", (MAX_SEEN,)):
            self.seen.add((kind, key))

    def close(self) -> None:
        self.flush()
        if self.db is not None:
            self.db.close()
            self.db = None

    def _q(self, sql: str, args: tuple = ()) -> list[tuple]:
        assert self.db is not None
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    # -- the day ------------------------------------------------------------------------------

    def _start_day(self, day: int) -> None:
        if self.day >= 0:
            self.flush()
        self.day = day
        rows = self._q("SELECT entry FROM logbook WHERE day = ?", (day,))
        self.today = json.loads(rows[0][0]) if rows else {
            "records": 0, "sources": 0, "countries": 0, "new": [], "best": None,
            "tarpit": None, "shell": None}
        self.sources = set()
        self.countries = set()
        self.cased = {ip for (ip,) in self._q("SELECT ip FROM cases WHERE day = ?", (day,))}
        self.matched = {(m, ip) for m, ip in self._q(
            "SELECT mid, ip FROM matches WHERE day = ?", (day,))}
        self.missions = self._pick_missions(day)

    def _pick_missions(self, day: int) -> list[str]:
        """Three missions a day: two among those that happened in the last week, if any."""
        rows = self._q("SELECT DISTINCT mid FROM matches WHERE day >= ? AND day < ?",
                       (day - 7, day))
        feasible = sorted(m for (m,) in rows if m in MISSION_BY_ID)
        rng = random.Random(day * 7919)  # noqa: S311 - picking missions
        picked = rng.sample(feasible, min(2, len(feasible)))
        rest = [m.id for m in MISSIONS if m.id not in picked]
        picked += rng.sample(rest, 3 - len(picked))
        for mid in picked:
            with self.lock:
                assert self.db is not None
                self.db.execute("INSERT OR IGNORE INTO missions (day, mid) VALUES (?, ?)",
                                (day, mid))
        return picked

    def _first(self, kind: str, key: str, ip: str, name: str) -> bool:
        if not key or (kind, key) in self.seen or len(self.seen) >= MAX_SEEN:
            return False
        self.seen.add((kind, key))
        self.pending_seen.append((kind, key, self.day, ip))
        if len(self.today["new"]) < MAX_NEW_PER_DAY:
            self.today["new"].append({"kind": kind, "key": key, "name": name, "ip": ip})
        return True

    # -- observing ----------------------------------------------------------------------------

    def observe(self, e: dict[str, Any], *, last_day: int | None = None) -> int | None:
        """Take in one enriched record; returns the id of a case it opened, if any."""
        if not self.cfg.enabled or self.db is None:
            return None
        t = float(e.get("t") or time.time())
        if day_of(t) != self.day:
            self._start_day(day_of(t))
        ip = e.get("ip") or ""
        today = self.today
        today["records"] += 1
        if ip and len(self.sources) < 500_000:
            self.sources.add(ip)
            today["sources"] = max(today["sources"], len(self.sources))
        g = e.get("g") or {}
        cc = g.get("cc")
        if cc:
            self.countries.add(cc)
            today["countries"] = max(today["countries"], len(self.countries))
            if self._first("country", cc, ip, g.get("country") or cc):
                e["_new_country"] = True
        if g.get("asn"):
            self._first("network", str(g["asn"]), ip, f"AS{g['asn']} {g.get('org') or ''}"
                        .strip())
        for tag in e.get("tg") or ():
            fam = tag.split(":", 1)[0]
            if fam in ("family", "technique", "exploit", "tool", "probe"):
                self._first(fam, tag, ip, describe(tag)["name"])
        iv = int(e.get("iv") or 0)
        best = today.get("best")
        if iv and (best is None or (iv, len(e.get("why") or ())) >
                   (best["iv"], len(best["why"]))):
            today["best"] = {"ip": ip, "iv": iv, "why": list(e.get("why") or ()),
                             "k": e.get("k"), "x": e.get("x"), "t": t}
        d = e.get("d") or {}
        if e.get("k") == "tarpit_exit":
            held = float(d.get("duration_s") or 0)
            if held and (today["tarpit"] is None or held > today["tarpit"]["s"]):
                today["tarpit"] = {"ip": ip, "s": round(held, 1)}
        if e.get("k") == "session":
            n = len(d.get("commands") or ())
            if n and (today["shell"] is None or n > today["shell"]["commands"]):
                today["shell"] = {"ip": ip, "commands": n}
        for mid in self.missions:
            if (mid, ip) not in self.matched and MISSION_BY_ID[mid].check(e):
                self.matched.add((mid, ip))
                with self.lock:
                    assert self.db is not None
                    self.db.execute("INSERT OR IGNORE INTO matches VALUES (?, ?, ?)",
                                    (self.day, mid, ip))
        e.pop("_new_country", None)
        if iv >= self.cfg.case_level and ip and ip not in self.cased:
            return self._open_case(e, t, last_day)
        return None

    def _open_case(self, e: dict[str, Any], t: float, last_day: int | None) -> int | None:
        if len(self.cased) >= self.cfg.cases_per_day:
            return None
        self.cased.add(e["ip"])
        seen_before = None if self.memory is None else (
            last_day is not None and last_day < self.day)
        event = {k: v for k, v in e.items() if k not in ("d",)}
        event["d"] = {k: v for k, v in (e.get("d") or {}).items()
                      if k in ("commands", "downloads", "logins", "path", "method",
                               "protocol", "duration_s")}
        with self.lock:
            assert self.db is not None
            cur = self.db.execute(
                "INSERT INTO cases (t, day, ip, status, event, questions) "
                "VALUES (?, ?, ?, 'open', ?, '[]')",
                (t, self.day, e["ip"], json.dumps(event, ensure_ascii=False)))
            cid = int(cur.lastrowid)
            qs = make_questions(e, seen_before, self.kev, cid)
            self.db.execute("UPDATE cases SET questions = ?, max = ? WHERE id = ?",
                            (json.dumps(qs, ensure_ascii=False), POINTS * len(qs), cid))
        return cid

    def flush(self, now: float | None = None) -> None:
        if self.db is None or self.day < 0:
            return
        with self.lock:
            if self.pending_seen:
                self.db.executemany("INSERT OR IGNORE INTO seen VALUES (?, ?, ?, ?)",
                                    self.pending_seen)
                self.pending_seen = []
            self.db.execute("INSERT OR REPLACE INTO logbook VALUES (?, ?)",
                            (self.day, json.dumps(self.today, ensure_ascii=False)))
        self._settle_predictions(now)
        self._expire(now)

    def _expire(self, now: float | None) -> None:
        now = time.time() if now is None else now
        with self.lock:
            assert self.db is not None
            self.db.execute("UPDATE cases SET status = 'expired' WHERE status = 'open' "
                            "AND day < ?", (day_of(now) - self.cfg.open_days,))

    def _settle_predictions(self, now: float | None) -> None:
        """Did the sources come back? Asked of the long memory, one day after the case."""
        if self.memory is None:
            return
        now = time.time() if now is None else now
        today = day_of(now)
        rows = self._q("SELECT id, day, ip, predict FROM cases WHERE predict IS NOT NULL "
                       "AND outcome IS NULL AND day < ?", (today,))
        for cid, day, ip, _predict in rows:
            days = [d["day"] // DAY for d in self.memory.source_history(ip)["days"]]
            back = any(day < d <= day + 7 for d in days)
            if back:
                outcome = "back"
            elif today > day + 7:
                outcome = "gone"
            else:
                continue
            with self.lock:
                assert self.db is not None
                self.db.execute("UPDATE cases SET outcome = ? WHERE id = ?", (outcome, cid))

    # -- questions from the page --------------------------------------------------------------

    @staticmethod
    def _public(q: dict[str, Any]) -> dict[str, Any]:
        return {k: q[k] for k in ("id", "prompt", "options")}

    # What an open case shows: the evidence, not the console's reading of it.
    EVIDENCE = ("t", "k", "dp", "p", "x", "a", "sp", "d")

    @classmethod
    def evidence(cls, event: dict[str, Any]) -> dict[str, Any]:
        out = {k: event[k] for k in cls.EVIDENCE if k in event}
        g = event.get("g") or {}
        out["g"] = {k: g[k] for k in ("cc", "country", "asn", "org") if k in g}
        return out

    def case(self, cid: int) -> dict[str, Any] | None:
        rows = self._q("SELECT id, t, ip, status, event, questions, answers, score, max, "
                       "predict, outcome FROM cases WHERE id = ?", (cid,))
        if not rows:
            return None
        (cid, t, ip, status, event, questions, answers, score, mx, predict,
         outcome) = rows[0]
        qs = json.loads(questions)
        out = {"id": cid, "t": t, "ip": ip, "status": status, "event": json.loads(event),
               "score": score, "max": mx, "predict": predict, "outcome": outcome}
        if status == "solved":
            given = json.loads(answers or "{}")
            out["questions"] = [{**q, "given": given.get(q["id"])} for q in qs]
        else:
            out["event"] = self.evidence(out["event"])
            out["questions"] = [self._public(q) for q in qs]
        return out

    def answer(self, cid: int, answers: dict[str, str], predict: str | None,
               now: float | None = None) -> dict[str, Any] | None:
        rows = self._q("SELECT status, questions FROM cases WHERE id = ?", (cid,))
        if not rows:
            return None
        status, questions = rows[0]
        if status != "open":
            raise ValueError(f"this case is {status}")
        qs = json.loads(questions)
        score = sum(POINTS for q in qs if answers.get(q["id"]) == q["answer"])
        if predict not in (None, "back", "gone"):
            raise ValueError("predict is back, gone or nothing")
        with self.lock:
            assert self.db is not None
            self.db.execute("UPDATE cases SET status = 'solved', answers = ?, score = ?, "
                            "predict = ?, solved = ? WHERE id = ?",
                            (json.dumps({q["id"]: answers.get(q["id"]) for q in qs}), score,
                             predict, time.time() if now is None else now, cid))
        return self.case(cid)

    def skip(self, cid: int) -> bool:
        with self.lock:
            assert self.db is not None
            cur = self.db.execute("UPDATE cases SET status = 'skipped' WHERE id = ? AND "
                                  "status = 'open'", (cid,))
        return cur.rowcount > 0

    def submit_mission(self, mid: str, ip: str, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        day = day_of(now)
        if mid not in MISSION_BY_ID:
            raise KeyError(mid)
        if not self._q("SELECT 1 FROM missions WHERE day = ? AND mid = ?", (day, mid)):
            raise KeyError(mid)
        ok = bool(self._q("SELECT 1 FROM matches WHERE day = ? AND mid = ? AND ip = ?",
                          (day, mid, ip.strip())))
        qualified = self._q("SELECT count(*) FROM matches WHERE day = ? AND mid = ?",
                            (day, mid))[0][0]
        if ok:
            with self.lock:
                assert self.db is not None
                self.db.execute("UPDATE missions SET ip = ?, done = ? WHERE day = ? AND "
                                "mid = ? AND done IS NULL", (ip.strip(), now, day, mid))
        return {"ok": ok, "qualified": qualified}

    # -- the summary --------------------------------------------------------------------------

    def summary(self, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        today = day_of(now)
        if today != self.day:
            self._start_day(today)
        self.flush(now)
        case_points, solved, mx = self._q(
            "SELECT coalesce(sum(score), 0), count(*), coalesce(sum(max), 0) FROM cases "
            "WHERE status = 'solved'")[0]
        mission_days = {d for (d,) in self._q("SELECT DISTINCT day FROM missions WHERE "
                                              "done IS NOT NULL")}
        missions_done = self._q("SELECT count(*) FROM missions WHERE done IS NOT NULL")[0][0]
        points = case_points + missions_done * POINTS * 2
        rank = next(name for floor, name in reversed(RANKS) if points >= floor)
        following = next(((floor, name) for floor, name in RANKS if floor > points), None)
        case_days = {d for (d,) in self._q("SELECT DISTINCT day FROM cases WHERE status = "
                                           "'solved'")}
        active = case_days | mission_days
        streak = 0
        d = today if today in active else today - 1
        while d in active:
            streak += 1
            d -= 1
        predictions = self._q("SELECT predict, outcome FROM cases WHERE outcome IS NOT NULL")
        right = sum(1 for p, o in predictions if p == o)
        open_cases = [{"id": cid, "t": t, "ip": ip, "event": self.evidence(json.loads(ev))}
                      for cid, t, ip, ev in self._q(
                          "SELECT id, t, ip, event FROM cases WHERE status = 'open' "
                          "ORDER BY t DESC LIMIT 50")]
        recent = [{"id": cid, "t": t, "ip": ip, "score": sc, "max": m, "predict": p,
                   "outcome": o}
                  for cid, t, ip, sc, m, p, o in self._q(
                      "SELECT id, t, ip, score, max, predict, outcome FROM cases WHERE "
                      "status = 'solved' ORDER BY solved DESC LIMIT 20")]
        missions = []
        for mid, ip, done in self._q("SELECT mid, ip, done FROM missions WHERE day = ?",
                                     (today,)):
            m = MISSION_BY_ID.get(mid)
            if m is None:
                continue
            qualified = self._q("SELECT count(*) FROM matches WHERE day = ? AND mid = ?",
                                (today, mid))[0][0]
            missions.append({"id": mid, "title": m.title, "hint": m.hint, "done": done,
                             "ip": ip, "qualified": qualified})
        logbook = []
        for day, entry in self._q("SELECT day, entry FROM logbook ORDER BY day DESC LIMIT 14"):
            e = json.loads(entry)
            e["day"] = day * DAY
            e["cases"], e["points"] = self._q(
                "SELECT count(*), coalesce(sum(score), 0) FROM cases WHERE day = ? AND "
                "status = 'solved'", (day,))[0]
            e["missions"] = self._q("SELECT count(*) FROM missions WHERE day = ? AND "
                                    "done IS NOT NULL", (day,))[0][0]
            logbook.append(e)
        return {
            "points": points, "rank": rank,
            "next": {"points": following[0], "rank": following[1]} if following else None,
            "cases_solved": solved, "accuracy": round(case_points / mx, 2) if mx else None,
            "missions_done": missions_done, "streak": streak,
            "predictions": {"settled": len(predictions), "right": right},
            "open": open_cases, "recent": recent, "missions": missions,
            "logbook": logbook, "species": self.species(now),
        }

    def species(self, now: float | None = None) -> dict[str, Any] | None:
        """The family, technique or exploit heard from the most sources this week."""
        if self.memory is None:
            return None
        best = None
        for row in self.memory.trends(now, days=7, min_sources=1):
            if not row["tag"].startswith(("family:", "technique:", "exploit:")):
                continue
            total = sum(row["series"])
            if total and (best is None or total > best[0]):
                best = (total, row)
        if best is None:
            return None
        total, row = best
        return {**describe(row["tag"]), "sources": total, "series": row["series"]}
