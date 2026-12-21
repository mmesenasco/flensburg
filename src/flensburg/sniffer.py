"""Passive capture of SYNs, and of UDP and ICMP when asked.

A raw ``AF_PACKET`` socket in cooked mode (``SOCK_DGRAM``) receives layer-3 packets from one
interface. The kernel BPF filter in :mod:`flensburg.bpf` passes only bare SYNs, so this code never
sees established traffic. Each SYN addressed to this host becomes one ``syn`` record, unless its
destination port is excluded. Nothing is ever sent on this socket.

With ``udp.enabled`` or ``icmp.enabled`` the filter also passes UDP datagrams and ICMP packets,
in both directions: those this host sends are not recorded, only remembered for two minutes, so
that the answers to its own DNS, NTP or ping are not taken for anything else.
"""

from __future__ import annotations

import asyncio
import base64
import socket
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable

from . import bpf
from .config import IcmpConfig, UdpConfig
from .packets import Datagram, parse_datagram, parse_syn
from .pipeline import Pipeline
from .records import Record

ETH_P_ALL = 0x0003
PACKET_HOST = 0  # packet addressed to this host
PACKET_OUTGOING = 4  # packet this host sent
#: How long this host's own outgoing flows are remembered, and how many.
OWN_FLOW_S = 120.0
OWN_FLOWS_MAX = 4096
#: Packets read per wake-up before yielding to the event loop.
BATCH = 256
RECV_SIZE = 9216  # at least bpf.DATAGRAM_SNAPLEN


class CaptureError(Exception):
    """The capture socket could not be opened."""


def open_socket(interface: str, udp: bool = False, icmp: bool = False) -> socket.socket:
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    except PermissionError as exc:
        raise CaptureError(
            "opening a packet socket needs the CAP_NET_RAW capability "
            "(compose: cap_add: [NET_RAW])"
        ) from exc
    except (AttributeError, OSError) as exc:
        raise CaptureError(f"packet sockets are not available here: {exc}") from exc
    try:
        bpf.attach(sock, bpf.build_filter(udp, icmp))
        sock.bind((interface, 0))
    except OSError as exc:
        sock.close()
        raise CaptureError(f"cannot capture on {interface!r}: {exc.strerror or exc}") from exc
    sock.setblocking(False)
    return sock


class RateLimit:
    """At most ``per_s`` records a second overall and ``per_source_min`` per source a minute."""

    def __init__(self, per_s: int, per_source_min: int) -> None:
        self.per_s, self.per_source_min = per_s, per_source_min
        self.second, self.in_second = 0, 0
        self.minute = 0
        self.by_source: dict[str, int] = {}

    def allow(self, source: str, now: float) -> bool:
        second, minute = int(now), int(now // 60)
        if second != self.second:
            self.second, self.in_second = second, 0
        if minute != self.minute:
            self.minute, self.by_source = minute, {}
        n = self.by_source.get(source, 0)
        if self.in_second >= self.per_s or n >= self.per_source_min:
            return False
        self.in_second += 1
        if len(self.by_source) < 100_000:
            self.by_source[source] = n + 1
        return True


class SynSniffer:
    def __init__(self, pipeline: Pipeline, excluded_ports: Iterable[int],
                 services: dict[str, list[int]] | None = None, *,
                 udp: UdpConfig | None = None, icmp: IcmpConfig | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.pipeline = pipeline
        self.excluded = frozenset(excluded_ports)
        # Port -> what a SYN to it finds: "open" or "tarpit"; any other port has nothing behind it.
        self.port_state = None if services is None else {
            port: "tarpit" if name.startswith("tarpit") else "open"
            for name, ports in services.items() for port in ports}
        self.udp = udp if udp is not None and udp.enabled else None
        self.icmp = icmp if icmp is not None and icmp.enabled else None
        self.udp_ports = frozenset(self.udp.ports) if self.udp else frozenset()
        self.udp_limit = RateLimit(self.udp.max_per_s, self.udp.max_per_source_per_min) \
            if self.udp else None
        self.icmp_limit = RateLimit(self.icmp.max_per_s, self.icmp.max_per_source_per_min) \
            if self.icmp else None
        self.clock = clock
        #: This host's recent outgoing flows: (remote address, remote port or None) -> time.
        self.own: OrderedDict[tuple[str, int | None], float] = OrderedDict()
        self.own_addresses: set[str] = set()

    def _remember(self, remote: str, port: int | None, local: str, now: float) -> None:
        key = (remote, port)
        self.own.pop(key, None)
        self.own[key] = now
        if len(self.own_addresses) < 64:
            self.own_addresses.add(local)
        while len(self.own) > OWN_FLOWS_MAX:
            self.own.popitem(last=False)

    def _ours(self, remote: str, port: int | None, now: float) -> bool:
        for key in ((remote, port), (remote, None)):
            t = self.own.get(key)
            if t is not None and now - t <= OWN_FLOW_S:
                return True
        return False

    def handle(self, packet: bytes, address: tuple) -> None:
        """Turn one captured packet into a record. ``address`` is the ``recvfrom`` address."""
        counters = self.pipeline.counters
        counters["captured"] += 1
        # (ifname, proto, pkttype, hatype, addr): keep only packets addressed to this host.
        if len(address) >= 3 and address[2] == PACKET_OUTGOING and (self.udp or self.icmp):
            self._outgoing(packet, address[1])
            return
        if len(address) < 3 or address[2] != PACKET_HOST:
            counters["ignored_not_for_host"] += 1
            return
        if (self.udp or self.icmp) and packet and \
                packet[9 if packet[0] >> 4 == 4 else 6:][:1] not in (b"\x06", b""):
            self._datagram(packet, address[1])
            return
        syn = parse_syn(packet, address[1])
        if syn is None:
            counters["ignored_malformed"] += 1
            return
        if syn.dst_port in self.excluded:
            counters["ignored_excluded_port"] += 1
            return
        detail = {
            "ip_version": syn.version,
            "ttl": syn.ttl,
            "window": syn.window,
            "flags": syn.flags,
            "tcp_options": syn.options,
        }
        if syn.ip_id is not None:
            detail["ip_id"] = syn.ip_id
        if self.port_state is not None:
            detail["port_state"] = self.port_state.get(syn.dst_port, "closed")
        self.pipeline.offer(Record(
            kind="syn",
            src_ip=syn.src_ip,
            src_port=syn.src_port,
            dst_port=syn.dst_port,
            proto="tcp",
            sensor=self.pipeline.sensor,
            seq=self.pipeline.sequencer.next(),
            detail=detail,
        ))

    def _outgoing(self, packet: bytes, protocol: int) -> None:
        """Remember where this host sent something, to recognise the answers."""
        now = self.clock()
        d = parse_datagram(packet, protocol, payload_max=0)
        if d is not None:
            self._remember(d.dst_ip, d.dst_port, d.src_ip, now)
            if d.proto == "icmp":
                self._remember(d.dst_ip, None, d.src_ip, now)
            return
        syn = parse_syn(packet, protocol)
        if syn is not None:
            self._remember(syn.dst_ip, None, syn.src_ip, now)

    def _datagram(self, packet: bytes, protocol: int) -> None:
        counters = self.pipeline.counters
        d = parse_datagram(packet, protocol,
                           payload_max=self.udp.payload_bytes if self.udp else 0)
        if d is None:
            counters["ignored_malformed"] += 1
            return
        now = self.clock()
        if d.proto == "udp":
            if self.udp is None or self.udp_limit is None:
                counters["ignored_udp_off"] += 1
                return
            if self.udp_ports and d.dst_port not in self.udp_ports or \
                    d.dst_port in self.excluded:
                counters["ignored_excluded_port"] += 1
                return
            if self._ours(d.src_ip, d.src_port, now):
                counters["ignored_own_reply"] += 1
                return
            if not self.udp_limit.allow(d.src_ip, now):
                counters["udp_rate_limited"] += 1
                return
            detail = {"ip_version": d.version, "ttl": d.ttl, "length": d.length}
            if d.payload:
                detail["bytes_b64"] = base64.b64encode(d.payload).decode("ascii")
            # Cut by the limit here, or a fragment whose rest never reached the sniffer.
            detail["truncated"] = len(d.payload) < d.length
            self.pipeline.offer(Record(
                kind="udp", src_ip=d.src_ip, src_port=d.src_port, dst_port=d.dst_port,
                proto="udp", sensor=self.pipeline.sensor, seq=self.pipeline.sequencer.next(),
                detail=detail))
            return
        if self.icmp is None or self.icmp_limit is None:
            counters["ignored_icmp_off"] += 1
            return
        if self._is_own_icmp(d, now):
            counters["ignored_own_reply"] += 1
            return
        if not self.icmp_limit.allow(d.src_ip, now):
            counters["icmp_rate_limited"] += 1
            return
        self.pipeline.offer(Record(
            kind="icmp", src_ip=d.src_ip, proto="icmp", sensor=self.pipeline.sensor,
            seq=self.pipeline.sequencer.next(), detail=self._icmp_detail(d)))

    def _is_own_icmp(self, d: Datagram, now: float) -> bool:
        if d.quoted:
            # An error about a packet this host really sent there.
            q = d.quoted
            return self._ours(str(q.get("dst")), q.get("dst_port"), now) or \
                self._ours(str(q.get("dst")), None, now)
        return d.icmp_type in (0, 129, 14, 18) and self._ours(d.src_ip, None, now)

    @staticmethod
    def _icmp_detail(d: Datagram) -> dict:
        detail: dict = {"ip_version": d.version, "ttl": d.ttl, "length": d.length,
                        "type": d.icmp_type, "code": d.icmp_code}
        if d.icmp_name:
            detail["name"] = d.icmp_name
        if d.quoted:
            detail["quoted"] = d.quoted
        elif d.payload:
            detail["bytes_b64"] = base64.b64encode(d.payload).decode("ascii")
        return detail

    def _on_readable(self, sock: socket.socket) -> None:
        for _ in range(BATCH):
            try:
                packet, address = sock.recvfrom(RECV_SIZE)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                self.pipeline.counters["capture_errors"] += 1
                return
            self.handle(packet, address)

    async def run(self, interface: str,
                  opener: Callable[[str], socket.socket] = open_socket) -> None:
        if self.udp or self.icmp:
            sock = opener(interface, udp=bool(self.udp), icmp=bool(self.icmp))  # type: ignore[call-arg]
        else:
            sock = opener(interface)
        loop = asyncio.get_running_loop()
        loop.add_reader(sock.fileno(), self._on_readable, sock)
        try:
            await asyncio.Event().wait()
        finally:
            loop.remove_reader(sock.fileno())
            sock.close()
