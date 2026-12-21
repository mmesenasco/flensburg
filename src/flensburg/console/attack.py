"""MITRE ATT&CK® techniques for the console's tags.

The mapping is written here by hand and kept to what the record shows: a login attempt is
Brute Force, a known exploit is Exploit Public-Facing Application, a download-and-run is Ingress
Tool Transfer. It describes what the *source* did, seen from outside, so most techniques are
Reconnaissance and Initial Access; what a bot would do once inside is not guessed. Backscatter
describes an attack on this antenna's address, not by the source.

Technique identifiers and names are from MITRE ATT&CK (Enterprise). © The MITRE Corporation.
This work is reproduced and distributed with the permission of The MITRE Corporation.
"""

from __future__ import annotations

from collections.abc import Iterable

TECHNIQUES: dict[str, tuple[str, str]] = {
    # id: (name, tactic)
    "T1595.001": ("Active Scanning: Scanning IP Blocks", "Reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1584.005": ("Compromise Infrastructure: Botnet", "Resource Development"),
    "T1219": ("Remote Access Tools", "Command and Control"),
    "T1090": ("Proxy", "Command and Control"),
    "T1090.003": ("Proxy: Multi-hop Proxy", "Command and Control"),
    "T1498.001": ("Network Denial of Service: Direct Network Flood", "Impact"),
    "T1498.002": ("Network Denial of Service: Reflection Amplification", "Impact"),
}

# Tags (exact, or a family prefix ending in ":") to techniques.
BY_TAG: dict[str, tuple[str, ...]] = {
    "activity:login": ("T1110.001",),
    "activity:dropper": ("T1105",),
    "activity:shell": ("T1059.004",),
    "activity:decoy": ("T1595.002",),
    "activity:udp-scan": ("T1595.001",),
    "activity:ping": ("T1595.001",),
    "activity:reflection": ("T1498.002",),
    "activity:spoofed-source": ("T1498.001",),
    "exploit:": ("T1190",),
    "probe:env-hunt": ("T1595.003",),
    "probe:phpmyadmin": ("T1595.003",),
    "probe:wordpress": ("T1595.003",),
    "probe:open-proxy": ("T1090",),
    "probe:open-proxy-http": ("T1090",),
    "probe:multi-protocol": ("T1595.002",),
    "probe:wrong-port-redis": ("T1595.002",),
    "probe:wrong-port-mongo": ("T1595.002",),
    "probe:": ("T1595.002",),
    "family:mirai": ("T1584.005",),
    "family:gafgyt": ("T1584.005",),
    "family:mozi": ("T1584.005",),
    "family:hajime": ("T1584.005",),
    "family:kaiten": ("T1584.005",),
    "family:gh0st": ("T1219",),
    "family:njrat": ("T1219",),
    "family:miner": ("T1496",),
    "technique:multi-arch": ("T1105",),
    "technique:echo-loader": ("T1105", "T1027"),
    "technique:ssh-key": ("T1098.004",),
    "technique:wipe-tracks": ("T1070.003",),
    "technique:arch-probe": ("T1082",),
    "network:tor": ("T1090.003",),
}
# Generic probes that only find out what answers on a port.
PORT_PROBES = frozenset({"probe:wrong-port-http", "probe:wrong-port-tls", "probe:wrong-port-ssh",
                         "probe:wrong-port-rpc", "probe:wrong-port-rdp", "probe:wrong-port-smb",
                         "probe:wrong-port-sip", "probe:wrong-port-other", "probe:binary-probe",
                         "probe:hello-world", "probe:dmdt"})

ATTRIBUTION = ("MITRE ATT&CK®. © The MITRE Corporation. This work is reproduced and distributed "
               "with the permission of The MITRE Corporation.")


def for_tag(tag: str) -> tuple[str, ...]:
    if tag in PORT_PROBES:
        return ("T1595.001",)
    if tag in BY_TAG:
        return BY_TAG[tag]
    family = tag.split(":", 1)[0] + ":"
    return BY_TAG.get(family, ())


def techniques(tags: Iterable[str], kind: str | None = None) -> list[str]:
    """Technique ids for a record's or a source's tags, in a stable order."""
    out: list[str] = []
    tags = list(tags)
    if "activity:login" in tags:
        # Trying passwords on a decoy is guessing, not a look for vulnerabilities.
        tags = [t for t in tags if t != "activity:decoy"]
    for tag in tags:
        for tid in for_tag(tag):
            if tid not in out:
                out.append(tid)
    if not out and kind in ("syn", "connect", "tarpit_enter", "tarpit_exit"):
        out.append("T1595.001")
    return out


def describe(tid: str) -> dict[str, str]:
    name, tactic = TECHNIQUES.get(tid, (tid, ""))
    url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
    return {"id": tid, "name": name, "tactic": tactic, "url": url}
