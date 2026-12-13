import pytest
from packetgen import LINUX_OPTIONS, ipv4, ipv6, tcp_header

from flensburg.packets import ETH_P_IP, ETH_P_IPV6, parse_syn, parse_tcp_options


def test_ipv4_syn():
    syn = parse_syn(ipv4(tcp_header(dst_port=2222, options=LINUX_OPTIONS)), ETH_P_IP)
    assert syn is not None
    assert (syn.version, syn.src_ip, syn.dst_ip) == (4, "198.51.100.7", "203.0.113.10")
    assert (syn.src_port, syn.dst_port, syn.ttl, syn.window) == (40000, 2222, 52, 64240)
    assert syn.flags == "S"
    assert syn.options == "M1460,S,T,N,W7"
    assert syn.ip_id == 0x1234


def test_ipv4_with_ip_options():
    syn = parse_syn(ipv4(tcp_header(), ihl=6))
    assert syn is not None and syn.dst_port == 22


def test_ipv6_syn():
    syn = parse_syn(ipv6(tcp_header(dst_port=445, flags=0x02 | 0x40 | 0x80)), ETH_P_IPV6)
    assert syn is not None
    assert (syn.version, syn.src_ip, syn.ttl, syn.dst_port) == (6, "2001:db8::7", 60, 445)
    assert syn.flags == "SEC"
    assert syn.ip_id is None


@pytest.mark.parametrize("flags", [0x12, 0x10, 0x04, 0x01, 0x00])
def test_not_a_bare_syn(flags):
    assert parse_syn(ipv4(tcp_header(flags=flags))) is None


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\x45",
        ipv4(tcp_header())[:30],                      # truncated TCP header
        ipv4(tcp_header(), proto=17),                 # UDP
        ipv4(tcp_header(), frag=0x0001),              # later fragment
        ipv6(tcp_header(), next_header=0),            # extension header
        ipv6(tcp_header())[:50],
        tcp_header(),                                 # no IP header at all
        ipv4(tcp_header(src_port=0)),
    ],
)
def test_malformed_or_ignored(packet):
    assert parse_syn(packet) is None


def test_protocol_mismatch():
    assert parse_syn(ipv4(tcp_header()), ETH_P_IPV6) is None


def test_bad_tcp_data_offset():
    packet = bytearray(ipv4(tcp_header()))
    packet[20 + 12] = 0x10  # data offset 1 word: less than the minimum
    assert parse_syn(bytes(packet)) is None


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", ""),
        (b"\x01\x01\x00", "N,N,E"),
        (b"\x02\x04\x05", "?"),          # option runs past the end
        (b"\x02", "?"),                  # length byte missing
        (b"\x02\x01", "?"),              # impossible length
        (b"\x1e\x03\xff", "K30"),        # unknown option
    ],
)
def test_option_parsing_is_defensive(data, expected):
    assert parse_tcp_options(data) == expected
