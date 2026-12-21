"""What UDP and ICMP records mean: scans, and backscatter of attacks on someone else.

*Backscatter* is the answer to a packet the antenna never sent. Two kinds:

- **reflection**: a DNS, NTP, SSDP, memcached, CLDAP, SNMP or similar *response* arrives
  unasked. Someone sent requests to that server with the antenna's address as the source: the
  antenna is the target of a reflection attack (or one of many addresses in a carpet bombing).
  The source of the record is the reflector, an innocent server, not the attacker.
- **spoofed source**: an ICMP error quotes a packet "from" the antenna to a third party. Someone
  used the antenna's address as a forged source, often in a SYN flood against that third party.

The antenna already leaves out answers to its own traffic. Everything here is read from the
record: nothing is contacted.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

# Services that answer over UDP and are used for reflection, by their port.
REFLECTORS: dict[int, tuple[str, str]] = {
    53: ("dns", "DNS"),
    123: ("ntp", "NTP"),
    1900: ("ssdp", "SSDP (UPnP)"),
    11211: ("memcached", "memcached"),
    389: ("cldap", "CLDAP"),
    161: ("snmp", "SNMP"),
    19: ("chargen", "CharGen"),
    17: ("qotd", "Quote of the Day"),
    111: ("portmap", "RPC portmapper"),
    137: ("netbios", "NetBIOS name service"),
    3702: ("wsd", "WS-Discovery"),
    5353: ("mdns", "mDNS"),
    3283: ("ard", "Apple Remote Desktop"),
    10001: ("ubiquiti", "Ubiquiti discovery"),
    37810: ("dvr", "DVR discovery"),
    1194: ("openvpn", "OpenVPN"),
    5683: ("coap", "CoAP"),
    27015: ("steam", "Steam/A2S"),
    500: ("ike", "IKE"),
    3478: ("stun", "STUN"),
    5060: ("sip", "SIP"),
    623: ("ipmi", "IPMI (server management)"),
    69: ("tftp", "TFTP"),
}

ICMP_MEANING = {
    "unreachable": "said the packet could not be delivered",
    "time exceeded": "said the packet ran out of hops",
    "packet too big": "said the packet was too big",
    "parameter problem": "rejected the packet",
    "redirect": "sent a redirect about the packet",
    "source quench": "asked to slow down",
}


def _payload(detail: dict[str, Any]) -> bytes:
    raw = detail.get("bytes_b64")
    if not isinstance(raw, str):
        return b""
    try:
        return base64.b64decode(raw, validate=False)
    except (binascii.Error, ValueError):
        return b""


def _is_response(service: str, data: bytes) -> bool | None:
    """True for an answer, False for a request, None when the bytes do not say."""
    if not data:
        return None
    if service in ("dns", "mdns"):
        return bool(data[2] & 0x80) if len(data) >= 12 else None
    if service == "ntp":
        mode = data[0] & 0x07
        if mode == 7:
            return bool(data[0] & 0x80)
        return mode in (4, 5) if mode else None
    if service == "ssdp":
        head = data[:16].upper()
        return head.startswith((b"HTTP/1.1 200", b"NOTIFY")) or (
            False if head.startswith(b"M-SEARCH") else None)
    if service == "memcached":
        body = data[8:] if len(data) > 8 else data
        if body.startswith((b"STAT ", b"VALUE ", b"END", b"VERSION")):
            return True
        return False if body[:5].lower() in (b"stats", b"get ", b"gets ") else None
    if service in ("snmp", "cldap"):
        if data[:1] != b"\x30":
            return None
        if service == "snmp":
            head = data[:40]
            if b"\xa2" in head:
                return True
            return False if any(b in head for b in (b"\xa0", b"\xa1", b"\xa5")) else None
        return b"\x64" in data[:20] or b"\x65" in data[:20]
    if service == "chargen":
        return len(data) > 1
    if service == "sip":
        return True if data.startswith(b"SIP/2.0 ") else False if b" SIP/2.0" in data[:400] \
            else None
    return None


def classify(kind: str, src_port: int | None, dst_port: int | None,
             detail: dict[str, Any]) -> dict[str, Any] | None:
    """{"type": "reflection" | "spoofed" | "scan" | "ping", ...} for a UDP or ICMP record."""
    if kind == "udp":
        data = _payload(detail)
        by_src = REFLECTORS.get(src_port or -1)
        by_dst = REFLECTORS.get(dst_port or -1)
        if by_src and (by_dst is None or by_src == by_dst):
            response = _is_response(by_src[0], data)
            if response or (response is None and (dst_port or 0) >= 1024):
                return {"type": "reflection", "service": by_src[0], "name": by_src[1],
                        "sure": bool(response), "bytes": detail.get("length")}
        if by_dst:
            response = _is_response(by_dst[0], data)
            if response is not True:
                return {"type": "scan", "service": by_dst[0], "name": by_dst[1]}
        if _is_response("sip", data) is False:  # exchanges listen on many other ports
            return {"type": "scan", "service": "sip", "name": f"SIP on port {dst_port}"}
        return {"type": "scan", "service": None, "name": f"UDP port {dst_port}"}
    if kind == "icmp":
        quoted = detail.get("quoted")
        name = str(detail.get("name") or f"type {detail.get('type')}")
        if isinstance(quoted, dict):
            proto = str(quoted.get("proto") or "")
            port = quoted.get("dst_port")
            return {"type": "spoofed", "name": name, "victim": quoted.get("dst"),
                    "proto": proto, "port": port, "service": proto,
                    "meaning": ICMP_MEANING.get(name, "answered")}
        if name == "echo request":
            return {"type": "ping", "name": name}
        return {"type": "other", "name": name}
    return None


def sentence(bs: dict[str, Any], src_ip: str) -> str:
    """One line for the record's detail."""
    t = bs.get("type")
    if t == "reflection":
        sure = "" if bs.get("sure") else " (probably)"
        return (f"{bs['name']} response nobody here asked for{sure}: someone sent requests to "
                f"{src_ip} with your address as the source. {src_ip} is a reflector, not the "
                f"attacker; you are the target, or one of many.")
    if t == "spoofed":
        if bs.get("ours"):
            return (f"{src_ip}'s firewall refused a reply the sensor sent to its own scan "
                    f"(ICMP {bs.get('meaning', 'error')}): our answer rejected, not a forged "
                    f"source.")
        where = f"{bs.get('victim')}" + (f" port {bs['port']}" if bs.get("port") else "")
        return (f"{src_ip} {bs.get('meaning', 'answered')} about a {bs.get('proto') or ''} "
                f"packet 'from' you to {where} that you never sent: your address is used as a "
                f"forged source.")
    if t == "scan":
        return f"UDP probe for {bs['name']}."
    if t == "ping":
        return "Ping (ICMP echo request)."
    return ""
