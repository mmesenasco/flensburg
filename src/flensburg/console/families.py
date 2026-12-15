"""Bot families and techniques read out of shell sessions and payload commands.

Bots that log into Telnet or exploit a router run a handful of shell commands, and each family
has habits: the made-up applet name Mirai uses to check for a real BusyBox, the chain of ``cd``
Gafgyt tries before downloading ``bins.sh``, the file names Mozi asks for. These rules are
written here by hand from those well-documented habits. They are hints, not proof: families copy
each other's loaders all the time, so a session can match more than one.

Each match comes with the piece of text that triggered it, so the page can show why.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str  # "family" or "technique"
    name: str
    pattern: re.Pattern
    about: str


def _r(text: str) -> re.Pattern:
    return re.compile(text, re.IGNORECASE | re.MULTILINE)


RULES = (
    Rule("mirai", "family", "Mirai family",
         re.compile(r"busybox\s+[A-Z0-9]{3,12}(?:\s|$)|^\s*enable\s*\n\s*system\s*\n\s*shell",
                    re.MULTILINE),
         "Checks for a real BusyBox with a made-up applet name, or opens the shell with "
         "enable / system / shell: the habits of Mirai and its many descendants."),
    Rule("gafgyt", "family", "Gafgyt / Bashlite family",
         _r(r"cd /tmp\s*\|\|\s*cd /var/run\s*\|\|\s*cd /mnt|\b(?:bins|gtop|8UsA|ohshit)\.sh\b"),
         "Tries cd /tmp || cd /var/run || cd /mnt, then downloads a script such as bins.sh: "
         "the loader of Gafgyt (Bashlite) and its copies."),
    Rule("mozi", "family", "Mozi",
         _r(r"\bMozi\.[ma]\b"),
         "Downloads Mozi.m or Mozi.a, the peer-to-peer botnet's binaries."),
    Rule("hajime", "family", "Hajime-like",
         _r(r"dd bs=52 count=1 if=\.s|cat \.s \|\| cp /bin/echo \.s"),
         "Copies a tiny loader with dd bs=52 from a file called .s, as Hajime does."),
    Rule("kaiten", "family", "Kaiten / Tsunami-like",
         _r(r"\b(?:kaiten|tsunami|ktn)\b"),
         "Names Kaiten or Tsunami, an old IRC-controlled bot still around."),
    Rule("gh0st", "family", "Gh0st RAT",
         _r(r"ll none ll|Gh0st\x00"),
         "A Gh0st RAT family beacon: a 5-byte variant tag, lengths, then a zlib stream."),
    Rule("njrat", "family", "njRAT / Bladabindi",
         _r(r"ll\|'\|'\|"),
         "An njRAT (Bladabindi) beacon: fields joined by ll|'|'|, several base64."),
    Rule("miner", "family", "Cryptominer",
         _r(r"\bxmrig\b|\bminerd\b|stratum\+tcp://|\bc3pool\b|\bsupportxmr\b"),
         "Installs a cryptocurrency miner or points one at a mining pool."),
    Rule("multi-arch", "technique", "Multi-architecture dropper",
         _r(r"\b[\w.-]*(?:mips|mpsl|arm[4-7]?|x86|m68k|sh4|ppc|spc|i686|i586)\b[^\n]*\n?"
            r"[\s\S]*?\b[\w.-]*(?:mips|mpsl|arm[4-7]?|x86|m68k|sh4|ppc|spc|i686|i586)\b"),
         "Tries binaries for several processor families in turn, so one of them runs on "
         "whatever device it landed on."),
    # Written to a file: a short hex echo on its own (YTVJEG, ECCHI) is a check that the
    # shell runs commands and decodes escapes, not a loader.
    Rule("echo-loader", "technique", "Binary written with echo",
         _r(r"echo\s+-[ne]+\s+['\"]?(?:\\\\?x[0-9a-f]{2}){8,}['\"]?\s*>{1,2}\s*\S"),
         "Writes a program byte by byte with echo -ne '\\x..' > file, for devices without "
         "wget or tftp."),
    Rule("arch-probe", "technique", "Reads the CPU type",
         _r(r"\b(?:dd\s+[^\n]*\bif=/bin/\S+|hexdump\b[^\n]*\s/bin/\S+|head\s+-c\s*\d+\s+/bin/"
            r"|cat\s+/bin/\S+\s*\|\s*head\b)|/proc/cpuinfo"),
         "Reads the header of a system binary (or /proc/cpuinfo) to learn the processor, so "
         "it can pick the right build of its malware."),
    Rule("ssh-key", "technique", "SSH key planted",
         _r(r"authorized_keys"),
         "Adds its own key to authorized_keys to come back without a password."),
    Rule("wipe-tracks", "technique", "Covers its tracks",
         _r(r"history -c|rm -rf? [^\n]*\.(?:bash_)?history|unset HISTFILE|>\s*/var/log/"),
         "Clears the shell history or the logs."),
    Rule("kill-rivals", "technique", "Kills rival bots",
         _r(r"pkill -9|killall -9|kill -9 \$\(|\bpkill\s+-f\b"),
         "Kills other processes, usually bots that got there first."),
)

BY_ID = {r.id: r for r in RULES}
MAX_TEXT = 20_000


def match(text: str) -> list[tuple[str, str]]:
    """(tag, evidence) for every rule the text matches, families first."""
    text = text[:MAX_TEXT]
    out: list[tuple[str, str]] = []
    for rule in RULES:
        m = rule.pattern.search(text)
        if m:
            evidence = " ".join(m.group(0).split())[:80]
            out.append((f"{rule.kind}:{rule.id}", evidence))
    return out
