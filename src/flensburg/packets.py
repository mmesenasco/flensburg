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
