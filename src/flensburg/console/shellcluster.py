"""Variants of one bot: shell sessions grouped by how alike their commands are.

The *Shell commands* pattern joins sessions whose first commands are the same once addresses,
URLs and random names are taken out. Bots of one family differ in small ways (another download
folder, one more ``cd``, the order of two ``chmod``), so identical sequences split a family into
many patterns. Here each session becomes a set of word shingles (three words in a row across its
commands); a session joins the variant it resembles most when the Jaccard similarity reaches
``THRESHOLD``, or starts a new one. A variant becomes a pattern only once it holds at least two
different command sequences: otherwise it would repeat the *Shell commands* pattern.

Everything comes from the records; nothing is downloaded.
"""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from dataclasses import dataclass, field

THRESHOLD = 0.5
SHINGLE = 3
MAX_CLUSTERS = 2000
MAX_SEQUENCES = 50  # distinct sequences remembered per variant
TOKEN = re.compile(r"[^\s;|&()<>'\"`]+|<url>|<ip>|<bytes>|<n>|<check>")


def shingles(commands: list[str]) -> frozenset[str]:
    words: list[str] = []
    for cmd in commands:
        words.extend(TOKEN.findall(cmd))
        words.append("⏎")
    if len(words) < SHINGLE:
        return frozenset({" ".join(words)}) if words else frozenset()
    return frozenset(" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1))


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class Variant:
    key: str
    label: str
    features: frozenset[str]
    sequences: set[str] = field(default_factory=set)
    members: dict[str, float] = field(default_factory=dict)  # ip -> last time


class ShellClusters:
    def __init__(self, threshold: float = THRESHOLD) -> None:
        self.threshold = threshold
        self.variants: OrderedDict[str, Variant] = OrderedDict()

    def add(self, ip: str, commands: list[str], t: float
            ) -> tuple[Variant, list[tuple[str, float]]] | None:
        """Place one session. Returns its variant and the members to join to its pattern now
        (all of them when the variant just got its second sequence, else this one), or None
        while the variant is not a pattern yet."""
        if not commands:
            return None
        features = shingles(commands)
        if not features:
            return None
        sequence = "\n".join(commands)
        best, best_score = None, 0.0
        for v in self.variants.values():
            score = jaccard(features, v.features)
            if score > best_score:
                best, best_score = v, score
        if best is None or best_score < self.threshold:
            key = hashlib.blake2b(sequence.encode(), digest_size=8).hexdigest()
            label = " ; ".join(commands[:3])[:140]
            best = Variant(key, label, features)
            self.variants[key] = best
            while len(self.variants) > MAX_CLUSTERS:
                self.variants.popitem(last=False)
        else:
            self.variants.move_to_end(best.key)
        was_pattern = len(best.sequences) >= 2
        if len(best.sequences) < MAX_SEQUENCES:
            best.sequences.add(sequence)
        best.members[ip] = t
        if len(best.sequences) < 2:
            return None
        if not was_pattern:
            return best, list(best.members.items())
        return best, [(ip, t)]
