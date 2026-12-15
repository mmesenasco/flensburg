"""Short explanations the console shows next to what it found.

Written for this project. The scanner notes say what kind of organisation scans, in general
terms; the console adds what the OpenFilters collection says about each one (site, reverse DNS,
user agents) at run time. Where nothing reliable is known, nothing is written: the page then
shows only the collection's own lines.
"""

from __future__ import annotations

# What each kind of scanning organisation is after.
CATEGORIES = {
    "search": ("Device search engine",
               "Scans the whole Internet and sells or publishes what answers: open ports, "
               "banners, certificates, software versions. People then search that index."),
    "asm": ("Attack surface management",
            "A security product that scans the Internet to find what belongs to its customers "
            "and warn them about exposed or vulnerable services."),
    "research": ("Research and measurement",
                 "Scans to study the Internet itself (how many devices, which software, how "
                 "fast things get patched) and usually publishes results or reports."),
    "nonprofit": ("Non-profit notification",
                  "Scans for exposed or vulnerable services and reports them, free of charge, "
                  "to network owners and national CERTs."),
    "intel": ("Threat intelligence",
              "Collects Internet-wide data to track attackers' infrastructure and sells or "
              "shares it as intelligence."),
    "ratings": ("Security ratings",
                "Scans organisations' networks to score their security posture, often for "
                "insurers or for checks on suppliers."),
    "data": ("IP data provider",
             "Scans to improve data about addresses (location, network, what runs there) that "
             "it sells or publishes."),
    "vendor": ("Security vendor research",
               "A security company's research team, scanning to follow threats and "
               "vulnerabilities in the wild."),
    "mixed": ("Several scanners",
              "Scanners grouped together in the collection without one organisation behind "
              "them."),
}

# Organisation (as named in the collection) -> (category, one line of our own, or "").
SCANNERS = {
    "shodan": ("search", "One of the oldest and best-known device search engines."),
    "censys": ("search", "Search engine and attack-surface product that grew out of the "
                         "University of Michigan's work on fast Internet-wide scanning (ZMap)."),
    "binaryedge": ("search", ""),
    "zoomeye": ("search", "Device search engine run by the Chinese security company Knownsec."),
    "fofa": ("search", "Chinese device search engine."),
    "quake": ("search", "Device search engine of the Chinese security company Qihoo 360."),
    "hunter": ("search", "Device search engine of the Chinese security company Qi An Xin."),
    "netlas": ("search", ""),
    "onyphe": ("search", "French search engine for Internet exposure and cyber defence data."),
    "leakix": ("search", "Search engine focused on leaks and misconfigured services."),
    "criminalip": ("search", "Search engine of the South Korean company AI Spera."),
    "modat": ("search", "Device search engine and Internet exposure data; it identifies its "
                        "scanners and publishes their addresses."),
    "driftnet": ("search", ""),
    "paloaltonetworks": ("asm", "Cortex Xpanse, Palo Alto Networks' attack-surface product."),
    "crowdstrikefalconsurface": ("asm", "CrowdStrike's attack-surface product."),
    "mandiantasm": ("asm", "Mandiant's (Google) attack-surface product."),
    "tenableasm": ("asm", "Tenable's attack-surface product."),
    "hadrian": ("asm", ""),
    "detectify": ("asm", ""),
    "intruder": ("asm", ""),
    "groupib": ("intel", "Group-IB research and attack-surface scanning."),
    "recordedfuture": ("intel", "Recorded Future and SecurityTrails, its Internet data "
                                "business."),
    "silentpush": ("intel", ""),
    "rapid7": ("research", "Project Sonar, Rapid7's Internet-wide research scans."),
    "internetmeasurementresearch": ("research", ""),
    "internetresearchproject": ("research", ""),
    "universities": ("research", "University research projects."),
    "cybergreen": ("research", "Non-profit that measures risky exposure across countries "
                               "and networks."),
    "dataplane": ("research", "Publishes free data about what its sensors see on the "
                              "Internet."),
    "netscout": ("research", ""),
    "shadowserver": ("nonprofit", "The Shadowserver Foundation: daily free reports to "
                                  "network owners and to more than a hundred national "
                                  "CERTs."),
    "bitsight": ("ratings", "Security ratings company; its scanners also run as Internet "
                            "Census Group."),
    "ipinfo": ("data", "IP address data provider, scanning for its census data."),
    "eset": ("vendor", "Research scans of the antivirus maker ESET."),
    "other": ("mixed", ""),
}

# Record kinds, as the antenna names them.
KINDS = {
    "syn": "A connection attempt seen by the sniffer: the first packet of a TCP handshake. "
           "Nothing answered it unless a listener, decoy or tarpit sits on that port.",
    "connect": "A client completed a TCP connection to a listener but sent nothing.",
    "payload": "A client connected to a listener and sent data. What it sent is kept (up to "
               "the read limit) and tells what it was looking for.",
    "session": "A login into the make-believe BusyBox shell behind Telnet, and every command "
               "typed in it. Nothing was executed and nothing was downloaded: the shell only "
               "plays along until the bot shows what it wanted to install.",
    "decoy": "An action on an OpenCanary decoy: a login attempt, a command, a request. The "
             "decoy imitates a real service so that clients go one step further.",
    "tarpit_enter": "A client was caught by a tarpit, a service that answers very slowly to "
                    "keep scanners busy.",
    "tarpit_exit": "A client left the tarpit; the record says how long it stayed.",
    "udp": "A UDP datagram: a probe for a UDP service, or a response nobody here asked for "
           "(backscatter of a reflection attack).",
    "icmp": "An ICMP packet: a ping, or an error about a packet 'from' this antenna that it "
            "never sent (its address used as a forged source).",
    "summary": "Every 5 minutes, one line per source with counts, from an antenna that sends "
               "summaries.",
}

# Hints of the TCP fingerprint (correlate.tcp_fingerprint).
TCP_HINTS = {
    "masscan-like": "Window 1024 and no TCP options: how masscan and similar fast scanners "
                    "build their packets.",
    "nmap SYN scan-like": "Window 1024 with only a maximum segment size option: typical of "
                          "nmap's SYN scan.",
    "crafted packet": "No TCP options at all: a scanner writing its own packets rather than "
                      "using the operating system.",
    "Linux/Unix stack": "Options and initial TTL 64 as sent by Linux and other Unix systems: "
                        "a normal program, a scanner using the system's sockets, or a "
                        "compromised server or device.",
    "Windows stack": "Options and initial TTL 128 as sent by Windows.",
    "network device stack": "Initial TTL 255: routers, firewalls and other network devices.",
}

# IoC lists: what being listed means.
LISTS = {
    "feodo": "Feodo Tracker (abuse.ch): command-and-control servers of banking and loader "
             "botnets such as Emotet, Dridex, QakBot. Few entries, high confidence.",
    "spamhaus-drop": "Spamhaus DROP: whole networks run by criminals or hijacked. Traffic from "
                     "them is unlikely to be legitimate.",
    "ipsum": "IPsum: how many public blocklists name the address. A score of 3 or more "
             "counts as listed. Busy research scanners are often in IPsum for their volume "
             "alone, so look at the score and at who scans.",
}

BADGES = {
    "kev": "The CVE is in CISA's catalogue of vulnerabilities known to be exploited in the "
           "wild.",
    "dropper": "The payload holds a download command or shell idiom: it tries to make the "
               "target fetch and run a program, usually malware.",
    "wordlist": "Sources that tried the same first three logins in the same order are "
                "probably using the same dictionary, often the same malware.",
    "tor": "A Tor exit relay: the traffic comes from someone using Tor, not from the relay's "
           "operator.",
    "cloud": "An address of a cloud provider: a rented virtual machine. Scanners and "
             "attackers rent them because they are cheap and change often; the provider "
             "is rarely the one scanning.",
    "research": "Listed in the OpenFilters collection of organisations that scan the whole "
                "Internet and say so.",
}


def scanner_cards(info: dict[str, dict]) -> dict[str, dict]:
    """Everything the page needs to explain each research scanner."""
    out = {}
    for org in sorted(set(info) | set(SCANNERS)):
        found = info.get(org, {})
        category, about = SCANNERS.get(org, (None, ""))
        cat = CATEGORIES.get(category or "")
        out[org] = {"title": found.get("title") or org, "site": found.get("site"),
                    "notes": found.get("notes", []), "about": about,
                    "category": cat[0] if cat else None,
                    "category_about": cat[1] if cat else None}
    return out


def glossary() -> dict[str, dict]:
    return {"kinds": KINDS, "tcp_hints": TCP_HINTS, "lists": LISTS, "badges": BADGES}
