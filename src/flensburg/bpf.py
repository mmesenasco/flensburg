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

SYN_FILTER: tuple[Instruction, ...] = (
    (_LD_W_ABS, 0, 0, (SKF_AD_OFF + SKF_AD_PROTOCOL) & 0xFFFFFFFF),
    (_JMP_JEQ_K, 0, 8, 0x0800),
    (_LD_B_ABS, 0, 0, 9),
    (_JMP_JEQ_K, 0, 13, 6),
    (_LD_H_ABS, 0, 0, 6),
    (_JMP_JSET_K, 11, 0, 0x1FFF),
    (_LDX_B_MSH, 0, 0, 0),
    (_LD_B_IND, 0, 0, 13),
    (_ALU_AND_K, 0, 0, 0x12),
    (_JMP_JEQ_K, 6, 7, 0x02),
    (_JMP_JEQ_K, 0, 6, 0x86DD),
    (_LD_B_ABS, 0, 0, 6),
    (_JMP_JEQ_K, 0, 4, 6),
    (_LD_B_ABS, 0, 0, 53),
    (_ALU_AND_K, 0, 0, 0x12),
    (_JMP_JEQ_K, 0, 1, 0x02),
    (_RET_K, 0, 0, SNAPLEN),
    (_RET_K, 0, 0, 0),
)


def attach(sock: socket.socket, program: tuple[Instruction, ...] = SYN_FILTER) -> None:
    """Attach ``program`` to ``sock`` with ``SO_ATTACH_FILTER``."""
    raw = b"".join(struct.pack("HBBI", code, jt, jf, k) for code, jt, jf, k in program)
    buffer = ctypes.create_string_buffer(raw, len(raw))
    fprog = struct.pack("HL", len(program), ctypes.addressof(buffer))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    # The kernel copies the program during setsockopt; the buffer can go away afterwards.
