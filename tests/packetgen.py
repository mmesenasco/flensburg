"""Build test packets with the standard library."""

import ipaddress
import struct


def tcp_header(src_port=40000, dst_port=22, flags=0x02, window=64240, options=b""):
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    offset = (20 + len(options)) // 4
    return struct.pack("!HHIIHHHH", src_port, dst_port, 1, 0, (offset << 12) | flags, window,
                       0, 0) + options


LINUX_OPTIONS = (b"\x02\x04\x05\xb4"          # MSS 1460
                 b"\x04\x02"                  # SACK permitted
                 b"\x08\x0a\x00\x00\x00\x01\x00\x00\x00\x00"  # timestamps
                 b"\x01"                      # NOP
                 b"\x03\x03\x07")             # window scale 7


def ipv4(tcp, src="198.51.100.7", dst="203.0.113.10", ttl=52, frag=0x4000, proto=6, ihl=5):
    options = b"\x00" * ((ihl - 5) * 4)
    total = ihl * 4 + len(tcp)
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, total, 0x1234, frag, ttl, proto, 0,
                         ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return header + options + tcp


def ipv6(tcp, src="2001:db8::7", dst="2001:db8::10", hop=60, next_header=6):
    header = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), next_header, hop,
                         ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed)
    return header + tcp
