"""Tags and a verdict for each source, in the spirit of GreyNoise's classification.

Tags come in four families:
- **tool**: what software sent the traffic, from the TCP fingerprint, HTTP user agents and the
  SSH client banner;
- **activity**: what it did (a known exploit, a probe, logins, a download-and-run);
- **actor**: who it is when that is known (a declared research scanner);
- **network**: where it comes from (a cloud provider, a Tor exit).

The verdict follows from the tags:
- a declared research scanner that did nothing aggressive is **benign**;
- a declared scanner that did is **suspicious**, because declared scanners should not;
- anything else with an aggressive tag is **malicious**;
- everything else (most of the traffic, scanning only) is **unknown**.

The rules are written here by hand. Tool tags are hints: a user agent can be forged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from . import families
from .intel import BY_ID
from .warninglists import GROUP_ABOUT


@dataclass(frozen=True)
class Tool:
    id: str
    name: str
    pattern: re.Pattern
    about: str


def _p(text: str) -> re.Pattern:
    return re.compile(text, re.IGNORECASE)


# HTTP user agents of well-known tools and libraries.
HTTP_TOOLS = (
    Tool("zgrab", "ZGrab", _p(r"zgrab"), "Banner grabber of the ZMap project, used by research "
         "scanners and by many others."),
    Tool("nmap", "Nmap", _p(r"nmap scripting engine|\bnmap\b"), "The network scanner Nmap, "
         "running its scripts."),
    Tool("masscan", "masscan", _p(r"masscan"), "The fast port scanner masscan, grabbing "
         "banners."),
    Tool("nuclei", "Nuclei", _p(r"nuclei"), "ProjectDiscovery's vulnerability scanner, which "
         "runs community templates for known CVEs."),
    Tool("sqlmap", "sqlmap", _p(r"sqlmap"), "SQL injection tool."),
    Tool("nikto", "Nikto", _p(r"nikto"), "Old-school web server scanner."),
    Tool("wpscan", "WPScan", _p(r"wpscan"), "WordPress scanner."),
    Tool("python", "Python HTTP library", _p(r"python-requests|python-urllib|aiohttp|httpx/|"
         r"python/\d"), "A script written in Python."),
    Tool("go", "Go HTTP client", _p(r"go-http-client|\bgo\b/\d|fasthttp"),
         "A program written in Go: many scanners and botnets are."),
    Tool("curl", "curl", _p(r"^curl/"), "The command-line tool curl."),
    Tool("wget", "Wget", _p(r"^wget/|busybox wget"), "The command-line tool Wget, often from "
         "an infected router or camera."),
    Tool("perl", "Perl LWP", _p(r"libwww-perl|lwp::"), "A Perl script."),
    Tool("java", "Java HTTP client", _p(r"^java/|apache-httpclient|okhttp"), "A Java program."),
    Tool("node", "Node.js HTTP client", _p(r"axios/|node-fetch|undici"), "A Node.js program."),
    Tool("headless", "Headless browser", _p(r"headlesschrome|phantomjs"), "A scripted "
         "browser."),
)

# SSH client banners.
SSH_TOOLS = (
    Tool("libssh", "libssh", _p(r"libssh"), "The libssh library, used by many brute-forcing "
         "bots."),
    Tool("paramiko", "Paramiko", _p(r"paramiko"), "Python's SSH library: a script."),
    Tool("go-ssh", "Go SSH", _p(r"SSH-2\.0-Go"), "Go's SSH library: many brute-forcing bots "
         "are written in Go."),
    Tool("openssh", "OpenSSH", _p(r"OpenSSH"), "The standard OpenSSH client, or something "
         "claiming to be it."),
    Tool("putty", "PuTTY", _p(r"PuTTY"), "The PuTTY client, or something claiming to be it."),
    Tool("asyncssh", "AsyncSSH", _p(r"AsyncSSH"), "Python's AsyncSSH library."),
    Tool("jsch", "JSch", _p(r"JSCH"), "Java's JSch library."),
)

SIP_TOOLS = (
    Tool("sipvicious", "SIPVicious", _p(r"friendly-scanner|sipvicious"), "The SIP auditing "
         "toolkit SIPVicious, the scanner most phone fraud starts with."),
    Tool("sipcli", "sipcli", _p(r"sipcli"), "A command-line SIP caller, often used to test "
         "whether an exchange places calls."),
    Tool("sipsak", "sipsak", _p(r"sipsak"), "The SIP diagnostic tool sipsak."),
    Tool("pplsip", "pplsip", _p(r"pplsip"), "A SIP scanner that calls itself pplsip."),
)

# Tools that sign what they send, whatever the protocol: a client id, a program name.
SIGNED_TOOLS = (
    Tool("lzr", "LZR", _p(r"\blzr"), "LZR, from Stanford's Internet measurement research: it sends "
         "the handshakes of many protocols to each open port to find services in unexpected "
         "places, usually with ZMap and ZGrab. Anyone can run it."),
)

# The made-up applet names Mirai-style bots use to check for a real BusyBox.
BUSYBOX_CHECK = re.compile(r"busybox\s+[A-Z0-9]{3,12}(?:\s|$)")
BUSYBOX_BOT = Tool("busybox-bot", "BusyBox bot (Mirai family)", BUSYBOX_CHECK,
                   "Checks for a real BusyBox with a made-up applet name, as Mirai and its many "
                   "descendants do.")

# TCP fingerprint hints (correlate.tcp_fingerprint) that point to a tool.
TCP_TOOLS = {
    "masscan-like": ("masscan-like", "masscan-like packets", "Window 1024 and no options: "
                     "masscan and similar fast scanners."),
    "nmap SYN scan-like": ("nmap-syn", "Nmap SYN scan", "Window 1024 with only a maximum "
                           "segment size: Nmap's SYN scan."),
    "crafted packet": ("crafted", "Crafted packets", "No TCP options at all: a scanner "
                       "writing its own packets."),
}

ACTIVITY = {
    "login": ("Logins", "malicious", "Tried user names and passwords."),
    "dropper": ("Download and run", "malicious", "Sent a payload that downloads and runs a "
                "program."),
    "tarpit": ("Caught in a tarpit", "unknown", "Connected to a tarpit and got stuck."),
    "payload": ("Sent data", "unknown", "Connected and sent something after the handshake."),
    "decoy": ("Decoy service hit", "unknown", "Connected to a decoy service (OpenCanary) such "
              "as RDP, SMB or a database."),
    "shell": ("Shell session", "malicious", "Logged into the make-believe BusyBox shell and "
              "typed commands."),
    "reflection": ("Reflector (backscatter)", "unknown", "Answered requests that someone sent "
                   "with your address as the source: a reflector used against you, not the "
                   "attacker."),
    "spoofed-source": ("Your address forged", "unknown", "Reported a packet 'from' you that you "
                       "never sent: someone uses your address as a forged source."),
    "reply-rejected": ("Our reply rejected", "unknown", "An ICMP error about a reply the sensor "
                       "sent to this host's own scan — its firewall refused it. Not spoofing."),
    "udp-scan": ("UDP probe", "unknown", "Probed a UDP service."),
    "ping": ("Ping", "unknown", "Sent an ICMP echo request."),
}

INTENTS = ("malicious", "unknown", "benign")
VERDICTS = {
    "malicious": "Did something aggressive: a known exploit, logins, or a download-and-run.",
    "suspicious": "A declared research scanner that did something aggressive. Declared "
                  "scanners normally only look.",
    "benign": "A declared research scanner that only looked.",
    "unknown": "Only scanned or probed: most of the Internet's background noise.",
}


def event_tags(e: dict[str, Any], tcp_label: str | None = None) -> list[str]:
    """Tags for one enriched record."""
    tags: list[str] = []
    kind = e.get("k")
    d = e.get("d") or {}
    if kind == "syn" and tcp_label:
        for hint, (tid, _, _) in TCP_TOOLS.items():
            if tcp_label.startswith(hint):
                tags.append(f"tool:{tid}")
    ua = d.get("user_agent")
    if isinstance(ua, str) and ua:
        for tool in HTTP_TOOLS:
            if tool.pattern.search(ua):
                tags.append(f"tool:{tool.id}")
                break
    dx = e.get("dx") or {}
    if dx.get("id") == "ssh":
        banner = next((v for k, v in dx.get("fields", []) if k == "version"), "")
        for tool in SSH_TOOLS:
            if tool.pattern.search(banner):
                tags.append(f"tool:{tool.id}")
                break
    signed = " ".join([str(d.get("tns_program", "")),
                       *(str(v) for k, v in dx.get("fields", []) if k == "client id")])
    tags += [f"tool:{tool.id}" for tool in SIGNED_TOOLS if tool.pattern.search(signed)]
    if dx.get("id") == "sip":
        agent = next((v for k, v in dx.get("fields", []) if k == "user agent"), "")
        tags += [f"tool:{tool.id}" for tool in SIP_TOOLS if tool.pattern.search(agent)][:1]
    for sid in e.get("ex") or ():
        sig = BY_ID.get(sid)
        if sig is not None:
            tags.append(f"{'exploit' if sig.kind == 'exploit' else 'probe'}:{sid}")
    if e.get("cr"):
        tags.append("activity:login")
    if (e.get("ix") or {}).get("dropper"):
        tags.append("activity:dropper")
    if kind == "session" and d.get("commands"):
        tags.append("activity:shell")
        if any(BUSYBOX_CHECK.search(str(c)) for c in d.get("commands") or ()):
            tags.append("tool:busybox-bot")
    for tag, _ in e.get("fm") or ():
        tags.append(tag)
    if kind == "tarpit_enter":
        tags.append("activity:tarpit")
    elif kind == "payload":
        tags.append("activity:payload")
    elif kind == "decoy":
        # Any decoy service hit (OpenCanary): RDP, SMB, a database, not only telnet and VNC.
        # The login decoys also get activity:login above when they captured a credential.
        tags.append("activity:decoy")
    bs = e.get("bs") or {}
    if bs.get("type") == "reflection":
        tags.append("activity:reflection")
    elif bs.get("type") == "spoofed":
        # Our own reply being rejected (the sender is scanning us) is not a forged source.
        tags.append("activity:reply-rejected" if bs.get("ours") else "activity:spoofed-source")
    elif bs.get("type") == "scan":
        tags.append("activity:udp-scan")
    elif bs.get("type") == "ping":
        tags.append("activity:ping")
    if e.get("rs"):
        tags.append(f"actor:{e['rs']}")
    if e.get("tor"):
        tags.append("network:tor")
    if "spamhaus-drop" in (e.get("i") or ()):
        tags.append("network:drop")
    if e.get("cl"):
        tags.append(f"network:cloud:{str(e['cl']).split(' ')[0].lower()}")
    for group in ("resolver", "sinkhole", "service", "vpn", "hosting"):
        if group in (e.get("mw") or {}):
            tags.append(f"network:{group}")
    return tags


GENERIC_ACTORS = frozenset("actor:" + g for g in
                           ("scanners", "misc", "other", "others", "unknown", "generic",
                            "unsorted", "unnamed scanner"))


def drop_generic_actor(tags: Any) -> list:
    """Drop the catch-all ``actor:scanners`` (and its kin) when a named scanner tag is there:
    ``actor:modat`` already says who it is, so the generic one only repeats the category."""
    tags = list(tags)
    named = any(t.startswith("actor:") and t not in GENERIC_ACTORS for t in tags)
    return [t for t in tags if not (named and t in GENERIC_ACTORS)]


def intent(tag: str) -> str:
    family, _, rest = tag.partition(":")
    if family in ("exploit", "family", "technique"):
        return "malicious"
    if family == "activity":
        return ACTIVITY.get(rest, ("", "unknown", ""))[1]
    if family == "actor":
        return "benign"
    if tag == "network:drop":
        # Spamhaus DROP lists networks hijacked or run by criminals, to be dropped whole.
        return "malicious"
    return "unknown"


def verdict(tags: Any, research: str | None = None, listed: bool = False) -> str:
    aggressive = any(intent(t) == "malicious" for t in tags)
    if research or any(t.startswith("actor:") for t in tags):
        return "suspicious" if aggressive else "benign"
    if aggressive:
        return "malicious"
    # On an IoC blocklist but with nothing aggressive seen here: a feed such as ipsum lists
    # addresses already caught attacking elsewhere, so this is more than unknown.
    return "suspicious" if listed else "unknown"


def describe(tag: str) -> dict[str, str]:
    """Name, family, intent and a sentence for a tag."""
    family, _, rest = tag.partition(":")
    name, about = rest, ""
    if family == "tool":
        tool = next((t for t in (*HTTP_TOOLS, *SSH_TOOLS, *SIP_TOOLS, *SIGNED_TOOLS,
                                 BUSYBOX_BOT)
                     if t.id == rest), None)
        if tool is not None:
            name, about = tool.name, tool.about
        else:
            hint = next((v for v in TCP_TOOLS.values() if v[0] == rest), None)
            if hint is not None:
                name, about = hint[1], hint[2]
    elif family == "probe" and rest == "multi-protocol":
        name = "Speaks several protocols"
        about = ("Sent several different application protocols (TLS, HTTP, Redis, …): a broad "
                 "scanner or fingerprinter rather than one exploit.")
    elif family in ("exploit", "probe"):
        sig = BY_ID.get(rest)
        if sig is not None:
            name = sig.name
            about = ("Known exploit" if family == "exploit" else "Probe") + (
                f" ({', '.join(sig.cves)})" if sig.cves else "")
    elif family == "activity":
        name, _, about = ACTIVITY.get(rest, (rest, "", ""))
    elif family in ("family", "technique"):
        rule = families.BY_ID.get(rest)
        if rule is not None:
            name, about = rule.name, rule.about
    elif family == "actor":
        name, about = rest, "Declared research scanner (OpenFilters)."
    elif family == "network":
        if rest == "tor":
            name, about = "Tor exit", "Traffic from a Tor exit relay."
        elif rest == "drop":
            name, about = "Spamhaus DROP network", ("A network Spamhaus lists as hijacked or "
                                                    "run by criminals: its traffic is to be "
                                                    "dropped whole.")
        elif rest.startswith("cloud:"):
            name, about = f"Cloud: {rest[6:]}", "A rented server of a cloud provider."
        elif rest in GROUP_ABOUT:
            name = {"resolver": "Public DNS resolver", "sinkhole": "Sinkhole",
                    "service": "Well-known service", "vpn": "VPN or relay",
                    "hosting": "Data centre"}.get(rest, rest)
            about = GROUP_ABOUT[rest] + " (MISP warninglists)"
    return {"tag": tag, "family": family, "name": name, "intent": intent(tag), "about": about}
