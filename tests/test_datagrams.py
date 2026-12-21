"""UDP and ICMP recording: passive, rate limited, and blind to this host's own traffic."""

import base64
import struct

from packetgen import ipv4, ipv6, tcp_header
from test_sniffer import PACKET_OUTGOING, address, make

from flensburg.config import IcmpConfig, UdpConfig
from flensburg.packets import ETH_P_IPV6, parse_datagram
from flensburg.sniffer import SynSniffer

ME = "203.0.113.10"


def udp(src_port=53, dst_port=40000, payload=b"\x12\x34\x81\x80\x00\x01"):
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def icmp_error(inner: bytes, icmp_type=3, code=3):
    return struct.pack("!BBHI", icmp_type, code, 0, 0) + inner


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def sniffer(udp_cfg=None, icmp_cfg=None, clock=None):
    pipeline, _ = make()
    s = SynSniffer(pipeline, excluded_ports=[8843],
                   udp=udp_cfg or UdpConfig(enabled=True),
                   icmp=icmp_cfg or IcmpConfig(enabled=True), clock=clock or Clock())
    return pipeline, s


def records(pipeline):
    out = []
    while not pipeline.queue.empty():
        out.append(pipeline.queue.get_nowait().to_dict())
    return out


def test_parse_icmp_error_quotes_the_original():
    inner = ipv4(udp(src_port=53, dst_port=1234), src=ME, dst="192.0.2.99", proto=17)
    d = parse_datagram(ipv4(icmp_error(inner), src="192.0.2.99", dst=ME, proto=1))
    assert d.proto == "icmp" and d.icmp_name == "unreachable"
    assert d.quoted == {"proto": "udp", "src": ME, "dst": "192.0.2.99", "src_port": 53,
                        "dst_port": 1234}
    d6 = parse_datagram(ipv6(udp(), next_header=17), ETH_P_IPV6)
    assert d6.proto == "udp" and d6.version == 6 and d6.src_port == 53


def test_unsolicited_udp_is_recorded():
    pipeline, s = sniffer()
    s.handle(ipv4(udp(), dst=ME, proto=17), address())
    (r,) = records(pipeline)
    assert r["kind"] == "udp" and r["proto"] == "udp" and r["src_port"] == 53
    assert base64.b64decode(r["detail"]["bytes_b64"]) == b"\x12\x34\x81\x80\x00\x01"
    # SYNs are still SYNs.
    s.handle(ipv4(tcp_header(dst_port=23), dst=ME), address())
    assert records(pipeline)[0]["kind"] == "syn"


def test_replies_to_own_traffic_are_not_recorded():
    clock = Clock()
    pipeline, s = sniffer(clock=clock)
    # This host asks its resolver; the answer is no backscatter.
    s.handle(ipv4(udp(src_port=40000, dst_port=53), src=ME, dst="192.0.2.53", proto=17),
             address(pkttype=PACKET_OUTGOING))
    s.handle(ipv4(udp(src_port=53, dst_port=40000), src="192.0.2.53", dst=ME, proto=17),
             address())
    assert records(pipeline) == [] and pipeline.counters["ignored_own_reply"] == 1
    # Two minutes later the same packet would be unsolicited.
    clock.t += 200
    s.handle(ipv4(udp(src_port=53, dst_port=40000), src="192.0.2.53", dst=ME, proto=17),
             address())
    assert len(records(pipeline)) == 1


def test_icmp_backscatter_and_own_errors():
    pipeline, s = sniffer()
    forged = ipv4(tcp_header(src_port=80, dst_port=5555, flags=0x12), src=ME, dst="192.0.2.77")
    s.handle(ipv4(icmp_error(forged), src="192.0.2.77", dst=ME, proto=1), address())
    (r,) = records(pipeline)
    assert r["kind"] == "icmp" and r["detail"]["quoted"]["dst"] == "192.0.2.77"
    # An error about a packet this host did send is not recorded.
    s.handle(ipv4(tcp_header(dst_port=443), src=ME, dst="192.0.2.80"),
             address(pkttype=PACKET_OUTGOING))
    mine = ipv4(tcp_header(dst_port=443), src=ME, dst="192.0.2.80")
    s.handle(ipv4(icmp_error(mine, 11, 0), src="198.51.100.1", dst=ME, proto=1), address())
    assert records(pipeline) == []
    # A ping from outside is recorded.
    s.handle(ipv4(struct.pack("!BBHHH", 8, 0, 0, 1, 1), src="192.0.2.5", dst=ME, proto=1),
             address())
    assert records(pipeline)[0]["detail"]["name"] == "echo request"


def test_floods_are_limited_and_ports_filtered():
    pipeline, s = sniffer(udp_cfg=UdpConfig(enabled=True, ports=[123, 1900],
                                            max_per_source_per_min=3))
    for _ in range(10):
        s.handle(ipv4(udp(dst_port=123), dst=ME, proto=17), address())
    s.handle(ipv4(udp(dst_port=9999), dst=ME, proto=17), address())
    assert len(records(pipeline)) == 3
    assert pipeline.counters["udp_rate_limited"] == 7
    assert pipeline.counters["ignored_excluded_port"] == 1


def test_off_by_default():
    pipeline, _ = make()
    s = SynSniffer(pipeline, excluded_ports=[])
    s.handle(ipv4(udp(), dst=ME, proto=17), address())
    assert records(pipeline) == []


def test_whole_datagrams_and_a_truthful_truncated():
    pipeline, s = sniffer()
    full = b"INVITE sip:1@x SIP/2.0\r\n" + b"x" * 1300
    s.handle(ipv4(udp(payload=full), dst=ME, proto=17), address())
    d = records(pipeline)[0]["detail"]
    assert base64.b64decode(d["bytes_b64"]) == full and d["truncated"] is False
    pipeline, s = sniffer(UdpConfig(enabled=True, payload_bytes=100))
    s.handle(ipv4(udp(payload=full), dst=ME, proto=17), address())
    d = records(pipeline)[0]["detail"]
    assert len(base64.b64decode(d["bytes_b64"])) == 100 and d["truncated"] is True


def test_the_socket_hands_over_what_a_record_may_keep():
    from flensburg import bpf
    from flensburg import sniffer as module
    top = UdpConfig.model_fields["payload_bytes"].metadata[1].le
    assert module.RECV_SIZE >= bpf.DATAGRAM_SNAPLEN >= top + 48
