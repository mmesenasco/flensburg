"""A classic BPF filter that lets only bare TCP SYN packets reach user space.

The kernel runs this program on every packet before flensburg sees it, so the Python side never
has to look at established traffic (tarpits, the feed, OpenCanary). Offsets start at the network
header because flensburg reads from an ``AF_PACKET``/``SOCK_DGRAM`` socket; the link-layer protocol
comes from the kernel's ancillary data (``SKF_AD_PROTOCOL``).

The program, in tcpdump-like notation::

     0  ld   [proto]                 ; ancillary: link-layer protocol
     1  jeq  #0x0800  jt 2  jf 10
     ; --- IPv4
     2  ldb  [9]                     ; IP protocol
     3  jeq  #6       jt 4  jf 17
     4  ldh  [6]                     ; flags + fragment offset
     5  jset #0x1fff  jt 17 jf 6     ; not the first fragment
     6  ldx  4*([0]&0xf)             ; IP header length
     7  ldb  [x+13]                  ; TCP flags
     8  and  #0x12                   ; SYN|ACK
     9  jeq  #0x02    jt 16 jf 17    ; SYN without ACK
     ; --- IPv6 (no extension headers)
    10  jeq  #0x86dd  jt 11 jf 17
    11  ldb  [6]                     ; next header
    12  jeq  #6       jt 13 jf 17
    13  ldb  [53]                    ; TCP flags (40 + 13)
    14  and  #0x12
    15  jeq  #0x02    jt 16 jf 17
    16  ret  #SNAPLEN
    17  ret  #0

With UDP or ICMP recording switched on (:func:`build_filter`), UDP datagrams (first
fragment) and ICMP/ICMPv6 packets addressed to this host pass too, with a larger snap length.
"""

from __future__ import annotations

import ctypes
import socket
import struct

SKF_AD_OFF = -0x1000
SKF_AD_PROTOCOL = 0
SO_ATTACH_FILTER = 26

#: Bytes of each accepted packet copied to user space: enough for a 60-byte IPv4 header, or a
#: 40-byte IPv6 header, plus a 60-byte TCP header.
SNAPLEN = 128

# Opcodes (linux/filter.h)
_LD_W_ABS = 0x20
_LD_H_ABS = 0x28
_LD_B_ABS = 0x30
_LD_B_IND = 0x50
_LDX_B_MSH = 0xB1
_ALU_AND_K = 0x54
_JMP_JEQ_K = 0x15
_JMP_JSET_K = 0x45
_RET_K = 0x06

Instruction = tuple[int, int, int, int]  # code, jt, jf, k

_JMP_JA = 0x05
IPPROTO_ICMP = 1
IPPROTO_UDP = 17
IPPROTO_ICMPV6 = 58

#: Bytes copied of a UDP or ICMP packet: the headers and the whole payload, up to a jumbo frame.
#: ``udp.payload_bytes`` decides how much of it a record keeps.
DATAGRAM_SNAPLEN = 9216


def build_filter(udp: bool = False, icmp: bool = False) -> tuple[Instruction, ...]:
    """The filter: bare SYNs always; whole UDP datagrams (first fragment) and ICMP/ICMPv6
    packets when asked. Written with labels and resolved here, so the branches stay forward
    jumps the kernel accepts."""
    prog: list[tuple[int, object, object, int] | str] = []

    def op(code: int, k: int = 0, jt: object = 0, jf: object = 0) -> None:
        prog.append((code, jt, jf, k))

    op(_LD_W_ABS, (SKF_AD_OFF + SKF_AD_PROTOCOL) & 0xFFFFFFFF)
    op(_JMP_JEQ_K, 0x0800, 0, "v6")
    # IPv4
    op(_LD_B_ABS, 9)
    op(_JMP_JEQ_K, 6, "tcp4", 0)
    if udp:
        op(_JMP_JEQ_K, IPPROTO_UDP, "udp4", 0)
    if icmp:
        op(_JMP_JEQ_K, IPPROTO_ICMP, "datagram", 0)
    op(_JMP_JA, "drop")
    prog.append("tcp4")
    op(_LD_H_ABS, 6)
    op(_JMP_JSET_K, 0x1FFF, "drop", 0)  # not the first fragment
    op(_LDX_B_MSH, 0)
    op(_LD_B_IND, 13)
    op(_ALU_AND_K, 0x12)
    op(_JMP_JEQ_K, 0x02, "syn", "drop")
    if udp:
        prog.append("udp4")
        op(_LD_H_ABS, 6)
        op(_JMP_JSET_K, 0x1FFF, "drop", "datagram")
    # IPv6 (no extension headers)
    prog.append("v6")
    op(_JMP_JEQ_K, 0x86DD, 0, "drop")
    op(_LD_B_ABS, 6)
    op(_JMP_JEQ_K, 6, "tcp6", 0)
    if udp:
        op(_JMP_JEQ_K, IPPROTO_UDP, "datagram", 0)
    if icmp:
        op(_JMP_JEQ_K, IPPROTO_ICMPV6, "datagram", 0)
    op(_JMP_JA, "drop")
    prog.append("tcp6")
    op(_LD_B_ABS, 53)
    op(_ALU_AND_K, 0x12)
    op(_JMP_JEQ_K, 0x02, "syn", "drop")
    prog.append("syn")
    op(_RET_K, SNAPLEN)
    if udp or icmp:
        prog.append("datagram")
        op(_RET_K, DATAGRAM_SNAPLEN)
    prog.append("drop")
    op(_RET_K, 0)

    labels: dict[str, int] = {}
    index = 0
    for item in prog:
        if isinstance(item, str):
            labels[item] = index
        else:
            index += 1
    out: list[Instruction] = []
    for item in prog:
        if isinstance(item, str):
            continue
        code, jt, jf, k = item
        here = len(out) + 1  # jumps count from the next instruction

        def rel(target: object, here: int = here) -> int:
            if isinstance(target, str):
                offset = labels[target] - here
                if not 0 <= offset <= 255:  # pragma: no cover - the program is short
                    raise ValueError("BPF jump out of range")
                return offset
            return int(target)  # type: ignore[call-overload]

        if code == _JMP_JA:
            out.append((code, 0, 0, rel(k)))
        else:
            out.append((code, rel(jt), rel(jf), k))
    return tuple(out)


SYN_FILTER: tuple[Instruction, ...] = build_filter()


def attach(sock: socket.socket, program: tuple[Instruction, ...] = SYN_FILTER) -> None:
    """Attach ``program`` to ``sock`` with ``SO_ATTACH_FILTER``."""
    raw = b"".join(struct.pack("HBBI", code, jt, jf, k) for code, jt, jf, k in program)
    buffer = ctypes.create_string_buffer(raw, len(raw))
    fprog = struct.pack("HL", len(program), ctypes.addressof(buffer))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    # The kernel copies the program during setsockopt; the buffer can go away afterwards.
