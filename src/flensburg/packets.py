"""Parsing of IPv4/IPv6 TCP SYN packets, with the standard library only.

Input is a layer-3 packet (as delivered by an ``AF_PACKET``/``SOCK_DGRAM`` socket), so the same
code works on Ethernet, PPP and tunnel interfaces. Everything here treats the packet as hostile:
every length is checked before it is used, and malformed input returns ``None``.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

IPPROTO_TCP = 6
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_FLAG_NAMES = ((TCP_FIN, "F"), (TCP_SYN, "S"), (TCP_RST, "R"), (TCP_PSH, "P"),
               (TCP_ACK, "A"), (TCP_URG, "U"), (TCP_ECE, "E"), (TCP_CWR, "C"))

# Most TCP options a SYN can carry before we stop reading (the option space is 40 bytes).
_MAX_OPTIONS = 20


@dataclass(frozen=True, slots=True)
class SynPacket:
    version: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ttl: int
    window: int
    flags: str
    #: Option layout in a compact, p0f-like form: ``M1460,S,T,N,W7``.
    options: str
    ip_id: int | None = None


def _flags_text(flags: int) -> str:
    return "".join(name for bit, name in _FLAG_NAMES if flags & bit)


def parse_tcp_options(data: bytes) -> str:
    """Describe TCP options compactly. Unknown or malformed options are shown, not trusted."""
    parts: list[str] = []
    i = 0
    while i < len(data) and len(parts) < _MAX_OPTIONS:
        kind = data[i]
        if kind == 0:  # end of option list
            parts.append("E")
            break
        if kind == 1:  # no-operation
            parts.append("N")
            i += 1
            continue
        if i + 1 >= len(data):
            parts.append("?")
            break
        length = data[i + 1]
        if length < 2 or i + length > len(data):
            parts.append("?")
            break
        body = data[i + 2:i + length]
        if kind == 2 and length == 4:
            parts.append(f"M{struct.unpack('!H', body)[0]}")
        elif kind == 3 and length == 3:
            parts.append(f"W{body[0]}")
        elif kind == 4 and length == 2:
            parts.append("S")
        elif kind == 8 and length == 10:
            parts.append("T")
        else:
            parts.append(f"K{kind}")
        i += length
    return ",".join(parts)


def _parse_tcp(segment: bytes) -> tuple[int, int, int, int, str] | None:
    if len(segment) < 20:
        return None
    src_port, dst_port, _seq, _ack, off_flags, window = struct.unpack("!HHIIHH", segment[:16])
    header_len = (off_flags >> 12) * 4
    if header_len < 20 or header_len > len(segment):
        return None
    flags = off_flags & 0xFF
    if not flags & TCP_SYN or flags & TCP_ACK:
        return None
    if src_port == 0 or dst_port == 0:
        return None
    return src_port, dst_port, window, flags, parse_tcp_options(segment[20:header_len])


def parse_syn(packet: bytes, protocol: int | None = None) -> SynPacket | None:
    """Return the SYN carried by ``packet``, or ``None`` if it is not a well-formed bare SYN.

    ``protocol`` is the link-layer protocol number (``ETH_P_IP`` or ``ETH_P_IPV6``); when it is
    ``None`` the IP version nibble decides.
    """
    if not packet:
        return None
    version = packet[0] >> 4
    if protocol == ETH_P_IP and version != 4 or protocol == ETH_P_IPV6 and version != 6:
        return None

    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        total_len = struct.unpack("!H", packet[2:4])[0]
        if ihl < 20 or len(packet) < ihl or total_len < ihl:
            return None
        ip_id = struct.unpack("!H", packet[4:6])[0]
        frag = struct.unpack("!H", packet[6:8])[0]
        if frag & 0x1FFF:  # not the first fragment: no TCP header here
            return None
        if packet[9] != IPPROTO_TCP:
            return None
        ttl = packet[8]
        src = str(ipaddress.IPv4Address(packet[12:16]))
        dst = str(ipaddress.IPv4Address(packet[16:20]))
        end = min(len(packet), total_len)
        tcp = _parse_tcp(packet[ihl:end])
        if tcp is None:
            return None
        return SynPacket(4, src, dst, tcp[0], tcp[1], ttl, tcp[2], _flags_text(tcp[3]), tcp[4],
                         ip_id)

    if version == 6:
        if len(packet) < 40:
            return None
        # Extension headers are not followed: a SYN behind them is rare and is left out.
        if packet[6] != IPPROTO_TCP:
            return None
        hop_limit = packet[7]
        src = str(ipaddress.IPv6Address(packet[8:24]))
        dst = str(ipaddress.IPv6Address(packet[24:40]))
        payload_len = struct.unpack("!H", packet[4:6])[0]
        end = min(len(packet), 40 + payload_len)
        tcp = _parse_tcp(packet[40:end])
        if tcp is None:
            return None
        return SynPacket(6, src, dst, tcp[0], tcp[1], hop_limit, tcp[2], _flags_text(tcp[3]),
                         tcp[4])

    return None


IPPROTO_UDP = 17
IPPROTO_ICMP = 1
IPPROTO_ICMPV6 = 58

# ICMP types that carry the start of the packet that caused them.
_ICMP4_ERRORS = {3: "unreachable", 4: "source quench", 5: "redirect", 11: "time exceeded",
                 12: "parameter problem"}
_ICMP6_ERRORS = {1: "unreachable", 2: "packet too big", 3: "time exceeded",
                 4: "parameter problem"}
_ICMP4_NAMES = {0: "echo reply", 8: "echo request", 13: "timestamp", 14: "timestamp reply",
                17: "address mask", 18: "address mask reply", **_ICMP4_ERRORS}
_ICMP6_NAMES = {128: "echo request", 129: "echo reply", 133: "router solicitation",
                134: "router advertisement", 135: "neighbour solicitation",
                136: "neighbour advertisement", 137: "redirect", **_ICMP6_ERRORS}
_PROTO_NAMES = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}


@dataclass(frozen=True, slots=True)
class Datagram:
    """A UDP datagram or an ICMP packet addressed to this host."""

    version: int
    proto: str  # "udp" or "icmp"
    src_ip: str
    dst_ip: str
    ttl: int
    length: int
    src_port: int | None = None
    dst_port: int | None = None
    payload: bytes = b""
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_name: str | None = None
    #: For ICMP errors: what the quoted original packet was (proto, src, dst, ports).
    quoted: dict | None = None


def _quoted(inner: bytes) -> dict | None:
    """The header of the packet an ICMP error quotes: who sent it to whom, on which ports."""
    if not inner:
        return None
    version = inner[0] >> 4
    if version == 4 and len(inner) >= 20:
        ihl = (inner[0] & 0x0F) * 4
        if ihl < 20 or len(inner) < ihl:
            return None
        proto, rest = inner[9], inner[ihl:]
        out = {"proto": _PROTO_NAMES.get(proto, str(proto)),
               "src": str(ipaddress.IPv4Address(inner[12:16])),
               "dst": str(ipaddress.IPv4Address(inner[16:20]))}
    elif version == 6 and len(inner) >= 40:
        proto, rest = inner[6], inner[40:]
        out = {"proto": _PROTO_NAMES.get(proto, str(proto)),
               "src": str(ipaddress.IPv6Address(inner[8:24])),
               "dst": str(ipaddress.IPv6Address(inner[24:40]))}
    else:
        return None
    if proto in (6, 17) and len(rest) >= 4:
        out["src_port"], out["dst_port"] = struct.unpack("!HH", rest[:4])
    return out


def parse_datagram(packet: bytes, protocol: int | None = None,
                   payload_max: int = 2048) -> Datagram | None:
    """Return the UDP datagram or ICMP packet in ``packet``, or ``None``."""
    if not packet:
        return None
    version = packet[0] >> 4
    if protocol == ETH_P_IP and version != 4 or protocol == ETH_P_IPV6 and version != 6:
        return None
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        total_len = struct.unpack("!H", packet[2:4])[0]
        if ihl < 20 or len(packet) < ihl or total_len < ihl:
            return None
        if struct.unpack("!H", packet[6:8])[0] & 0x1FFF:
            return None
        proto, ttl = packet[9], packet[8]
        src = str(ipaddress.IPv4Address(packet[12:16]))
        dst = str(ipaddress.IPv4Address(packet[16:20]))
        body, length = packet[ihl:total_len], total_len - ihl
    elif version == 6:
        if len(packet) < 40:
            return None
        proto, ttl = packet[6], packet[7]
        src = str(ipaddress.IPv6Address(packet[8:24]))
        dst = str(ipaddress.IPv6Address(packet[24:40]))
        length = struct.unpack("!H", packet[4:6])[0]
        body = packet[40:40 + length]
    else:
        return None
    if proto == IPPROTO_UDP:
        if len(body) < 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", body[:6])
        return Datagram(version, "udp", src, dst, ttl, max(0, ulen - 8), sport, dport,
                        bytes(body[8:8 + payload_max]))
    if proto == (IPPROTO_ICMP if version == 4 else IPPROTO_ICMPV6):
        if len(body) < 8:
            return None
        icmp_type, code = body[0], body[1]
        names, errors = (_ICMP4_NAMES, _ICMP4_ERRORS) if version == 4 else \
            (_ICMP6_NAMES, _ICMP6_ERRORS)
        quoted = _quoted(bytes(body[8:])) if icmp_type in errors else None
        return Datagram(version, "icmp", src, dst, ttl, length, icmp_type=icmp_type,
                        icmp_code=code, icmp_name=names.get(icmp_type), quoted=quoted,
                        payload=b"" if quoted else bytes(body[8:8 + 64]))
    return None
