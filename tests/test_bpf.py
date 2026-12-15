"""The kernel filter, checked with a small interpreter of the classic BPF subset it uses."""

import pytest
from packetgen import ipv4, ipv6, tcp_header

from flensburg import bpf
from flensburg.packets import ETH_P_IP, ETH_P_IPV6


def run_filter(program, packet: bytes, protocol: int) -> int:
    a = x = 0
    pc = 0
    ad_protocol = (bpf.SKF_AD_OFF + bpf.SKF_AD_PROTOCOL) & 0xFFFFFFFF

    def load(offset, size):
        if offset + size > len(packet):
            raise IndexError
        return int.from_bytes(packet[offset:offset + size], "big")

    try:
        while True:
            code, jt, jf, k = program[pc]
            pc += 1
            if code == bpf._LD_W_ABS:
                a = protocol if k == ad_protocol else load(k, 4)
            elif code == bpf._LD_H_ABS:
                a = load(k, 2)
            elif code == bpf._LD_B_ABS:
                a = load(k, 1)
            elif code == bpf._LD_B_IND:
                a = load(x + k, 1)
            elif code == bpf._LDX_B_MSH:
                x = 4 * (load(k, 1) & 0x0F)
            elif code == bpf._ALU_AND_K:
                a &= k
            elif code == bpf._JMP_JEQ_K:
                pc += jt if a == k else jf
            elif code == bpf._JMP_JSET_K:
                pc += jt if a & k else jf
            elif code == bpf._JMP_JA:
                pc += k
            elif code == bpf._RET_K:
                return k
            else:  # pragma: no cover
                raise AssertionError(f"unknown opcode {code:#x}")
    except IndexError:
        return 0  # the kernel drops packets when a load runs past the end


@pytest.mark.parametrize(("udp", "icmp"), [(False, False), (True, False), (False, True),
                                           (True, True)])
def test_program_jumps_stay_in_bounds(udp, icmp):
    program = bpf.build_filter(udp, icmp)
    for index, (code, jt, jf, k) in enumerate(program):
        if code in (bpf._JMP_JEQ_K, bpf._JMP_JSET_K):
            assert index + 1 + jt < len(program)
            assert index + 1 + jf < len(program)
        if code == bpf._JMP_JA:
            assert index + 1 + k < len(program)
    assert program[-1] == (bpf._RET_K, 0, 0, 0)


@pytest.mark.parametrize(
    ("packet", "protocol"),
    [
        (ipv4(tcp_header()), ETH_P_IP),
        (ipv4(tcp_header(), ihl=8), ETH_P_IP),
        (ipv4(tcp_header(flags=0x02 | 0x40 | 0x80)), ETH_P_IP),
        (ipv6(tcp_header()), ETH_P_IPV6),
    ],
)
def test_accepts_bare_syn(packet, protocol):
    assert run_filter(bpf.SYN_FILTER, packet, protocol) == bpf.SNAPLEN


@pytest.mark.parametrize(
    ("packet", "protocol"),
    [
        (ipv4(tcp_header(flags=0x12)), ETH_P_IP),      # SYN-ACK
        (ipv4(tcp_header(flags=0x10)), ETH_P_IP),      # ACK
        (ipv4(tcp_header(flags=0x18)), ETH_P_IP),      # data
        (ipv4(tcp_header(), proto=17), ETH_P_IP),      # UDP
        (ipv4(tcp_header(), frag=0x0003), ETH_P_IP),   # later fragment
        (ipv6(tcp_header(flags=0x12)), ETH_P_IPV6),
        (ipv6(tcp_header(), next_header=17), ETH_P_IPV6),
        (ipv4(tcp_header()), 0x0806),                  # ARP protocol number
        (ipv4(tcp_header())[:25], ETH_P_IP),           # truncated
    ],
)
def test_rejects_everything_else(packet, protocol):
    assert run_filter(bpf.SYN_FILTER, packet, protocol) == 0


def udp_header(src_port=53, dst_port=40000, payload=b"\x12\x34\x81\x80"):
    import struct
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


ICMP_UNREACH = b"\x03\x03\x00\x00\x00\x00\x00\x00"


def test_datagrams_pass_only_when_asked():
    plain, with_udp = bpf.build_filter(), bpf.build_filter(udp=True)
    with_icmp, both = bpf.build_filter(icmp=True), bpf.build_filter(True, True)
    udp4, udp6 = ipv4(udp_header(), proto=17), ipv6(udp_header(), next_header=17)
    icmp4, icmp6 = ipv4(ICMP_UNREACH, proto=1), ipv6(ICMP_UNREACH, next_header=58)
    for packet, protocol in ((udp4, ETH_P_IP), (udp6, ETH_P_IPV6)):
        assert run_filter(plain, packet, protocol) == 0
        assert run_filter(with_icmp, packet, protocol) == 0
        assert run_filter(with_udp, packet, protocol) == bpf.DATAGRAM_SNAPLEN
    for packet, protocol in ((icmp4, ETH_P_IP), (icmp6, ETH_P_IPV6)):
        assert run_filter(with_udp, packet, protocol) == 0
        assert run_filter(both, packet, protocol) == bpf.DATAGRAM_SNAPLEN
    # A later UDP fragment carries no header, and SYNs still pass.
    assert run_filter(both, ipv4(udp_header(), proto=17, frag=0x0003), ETH_P_IP) == 0
    assert run_filter(both, ipv4(tcp_header()), ETH_P_IP) == bpf.SNAPLEN
    assert run_filter(both, ipv4(tcp_header(flags=0x12)), ETH_P_IP) == 0
