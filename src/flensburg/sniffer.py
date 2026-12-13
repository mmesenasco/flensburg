"""Passive SYN capture.

A raw ``AF_PACKET`` socket in cooked mode (``SOCK_DGRAM``) receives layer-3 packets from one
interface. The kernel BPF filter in :mod:`flensburg.bpf` passes only bare SYNs, so this code never
sees established traffic. Each SYN addressed to this host becomes one ``syn`` record, unless its
destination port is excluded. Nothing is ever sent on this socket.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable, Iterable

from . import bpf
from .packets import parse_syn
from .pipeline import Pipeline
from .records import Record

ETH_P_ALL = 0x0003
PACKET_HOST = 0  # packet addressed to this host
#: Packets read per wake-up before yielding to the event loop.
BATCH = 256
RECV_SIZE = 2048


class CaptureError(Exception):
    """The capture socket could not be opened."""


def open_socket(interface: str) -> socket.socket:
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
        bpf.attach(sock)
        sock.bind((interface, 0))
    except OSError as exc:
        sock.close()
        raise CaptureError(f"cannot capture on {interface!r}: {exc.strerror or exc}") from exc
    sock.setblocking(False)
    return sock


class SynSniffer:
    def __init__(self, pipeline: Pipeline, excluded_ports: Iterable[int]) -> None:
        self.pipeline = pipeline
        self.excluded = frozenset(excluded_ports)

    def handle(self, packet: bytes, address: tuple) -> None:
        """Turn one captured packet into a record. ``address`` is the ``recvfrom`` address."""
        counters = self.pipeline.counters
        counters["captured"] += 1
        # (ifname, proto, pkttype, hatype, addr): keep only packets addressed to this host.
        if len(address) < 3 or address[2] != PACKET_HOST:
            counters["ignored_not_for_host"] += 1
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
        sock = opener(interface)
        loop = asyncio.get_running_loop()
        loop.add_reader(sock.fileno(), self._on_readable, sock)
        try:
            await asyncio.Event().wait()
        finally:
            loop.remove_reader(sock.fileno())
            sock.close()
