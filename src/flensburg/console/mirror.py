"""How the rest of the Internet sees an antenna.

Search engines scan every address and publish what answers; blocklists name addresses that
misbehave. An antenna answers on purpose (listeners, decoys, tarpits), so it ends up in both.
This compares what Shodan's InternetDB knows about the antenna's address with what the
antenna says it exposes, and checks the address against the console's own lists.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import urllib.parse
from typing import Any


async def resolve(url: str) -> str | None:
    """The address an antenna's feed URL points to."""
    host = urllib.parse.urlsplit(url).hostname
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=10)
    except (OSError, TimeoutError):
        return None
    return infos[0][4][0] if infos else None


def compare(services: dict[str, list[int]] | None, feed_port: int | None,
            seen: dict[str, Any] | None) -> dict[str, Any]:
    """What the antenna exposes against what the search engine saw."""
    exposed: dict[int, str] = {}
    for label, ports in (services or {}).items():
        for p in ports:
            exposed[int(p)] = label
    if feed_port:
        exposed.setdefault(int(feed_port), "feed (the antenna's own)")
    seen_ports = {int(p) for p in (seen or {}).get("ports") or []}
    rows = []
    for port in sorted(set(exposed) | seen_ports):
        rows.append({"port": port, "what": exposed.get(port),
                     "seen": port in seen_ports, "exposed": port in exposed})
    tags = [str(t) for t in (seen or {}).get("tags") or []]
    notes = []
    if seen is not None and not seen.get("found"):
        notes.append("InternetDB has nothing about this address yet: search engines have not "
                      "indexed it, or the data is older than the antenna.")
    unseen = [r["port"] for r in rows if r["exposed"] and not r["seen"]]
    extra = [r["port"] for r in rows if r["seen"] and not r["exposed"]]
    if seen and seen.get("found") and unseen:
        notes.append(f"{len(unseen)} exposed ports are not in the search engine's data yet: "
                     "its picture is older than the current configuration.")
    if extra:
        notes.append(f"Ports seen but not exposed by the antenna ({', '.join(map(str, extra))}): "
                     "an older configuration, or another service on the host (an SSH port for "
                     "administration, say).")
    if any(t.lower() == "honeypot" for t in tags):
        notes.append("Tagged as a honeypot: tools that read these tags skip the address, so "
                     "part of the traffic never arrives. Fewer decoy modules or more realistic "
                     "banners make the tag less likely.")
    return {"ports": rows, "tags": tags, "notes": notes,
            "share_seen": round(100 * (len(exposed) - len(unseen)) / len(exposed))
            if exposed and seen and seen.get("found") else None}
