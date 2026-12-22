import asyncio
import io
import json
import socket
import threading

import pytest
from packetgen import ipv4, tcp_header

from flensburg.packets import ETH_P_IP
from flensburg.pipeline import FileSink, Pipeline, StreamSink
from flensburg.sniffer import PACKET_HOST, CaptureError, SynSniffer, open_socket

PACKET_OUTGOING = 4


def make(queue_max=1000):
    out = io.StringIO()
    pipeline = Pipeline("test-sensor", queue_max, [StreamSink(out)])
    return pipeline, out


def address(pkttype=PACKET_HOST, proto=ETH_P_IP):
    return ("eth0", proto, pkttype, 1, b"\x00" * 6)


def test_syn_becomes_a_record():
    pipeline, _ = make()
    sniffer = SynSniffer(pipeline, excluded_ports=[8843])
    sniffer.handle(ipv4(tcp_header(dst_port=23)), address())
    record = pipeline.queue.get_nowait()
    data = record.to_dict()
    assert data["schema"] == "flensburg/1"
    assert data["kind"] == "syn" and data["proto"] == "tcp"
    assert (data["src_ip"], data["dst_port"], data["sensor"]) == ("198.51.100.7", 23,
                                                                  "test-sensor")
    assert data["detail"]["ttl"] == 52 and data["detail"]["ip_version"] == 4
    assert data["ts"].endswith("Z")


def test_ignored_packets_are_counted():
    pipeline, _ = make()
    sniffer = SynSniffer(pipeline, excluded_ports=[8843])
    sniffer.handle(ipv4(tcp_header(dst_port=8843)), address())
    sniffer.handle(ipv4(tcp_header()), address(pkttype=PACKET_OUTGOING))
    sniffer.handle(b"\x45garbage", address())
    assert pipeline.queue.empty()
    assert pipeline.counters["ignored_excluded_port"] == 1
    assert pipeline.counters["ignored_not_for_host"] == 1
    assert pipeline.counters["ignored_malformed"] == 1
    assert pipeline.counters["captured"] == 3


def test_full_queue_drops_and_counts():
    pipeline, _ = make(queue_max=2)
    sniffer = SynSniffer(pipeline, excluded_ports=[])
    for port in range(1, 6):
        sniffer.handle(ipv4(tcp_header(dst_port=port)), address())
    assert pipeline.queue.qsize() == 2
    assert pipeline.counters["dropped_queue_full"] == 3


def test_sequence_numbers_increase():
    pipeline, _ = make()
    sniffer = SynSniffer(pipeline, excluded_ports=[])
    for port in (1, 2, 3):
        sniffer.handle(ipv4(tcp_header(dst_port=port)), address())
    seqs = [pipeline.queue.get_nowait().seq for _ in range(3)]
    assert seqs == sorted(seqs) and len(set(seqs)) == 3


def test_writer_outputs_json_lines():
    async def scenario():
        pipeline, out = make()
        sniffer = SynSniffer(pipeline, excluded_ports=[])
        sniffer.handle(ipv4(tcp_header(dst_port=445)), address())
        writer = asyncio.create_task(pipeline.run_writer())
        await asyncio.sleep(0.05)
        writer.cancel()
        return out.getvalue()

    lines = asyncio.run(scenario()).splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["dst_port"] == 445


def test_file_sink_rotates(tmp_path):
    path = tmp_path / "records.jsonl"
    sink = FileSink(path, max_bytes=100)
    for _ in range(5):
        sink.write("x" * 40)
    sink.close()
    assert path.with_name("records.jsonl.1").exists()
    assert path.stat().st_size <= 100


def _can_capture() -> bool:
    try:
        open_socket("lo").close()
        return True
    except CaptureError:
        return False


@pytest.mark.skipif(not _can_capture(), reason="needs CAP_NET_RAW and AF_PACKET")
def test_real_capture_on_loopback():
    """A connection attempt to a closed local port must show up as one SYN record."""
    async def scenario():
        pipeline, _ = make()
        sniffer = SynSniffer(pipeline, excluded_ports=[])
        task = asyncio.create_task(sniffer.run("lo"))
        await asyncio.sleep(0.2)

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        target = probe.getsockname()[1]
        probe.close()

        def knock():
            s = socket.socket()
            s.settimeout(1)
            try:
                s.connect(("127.0.0.1", target))
            except OSError:
                pass
            finally:
                s.close()

        thread = threading.Thread(target=knock)
        thread.start()
        await asyncio.sleep(0.5)
        thread.join()
        task.cancel()
        records = []
        while not pipeline.queue.empty():
            records.append(pipeline.queue.get_nowait().to_dict())
        return target, records, pipeline.counters

    target, records, counters = asyncio.run(scenario())
    hits = [r for r in records if r["dst_port"] == target]
    assert len(hits) == 1, (records, counters)
    assert hits[0]["src_ip"] == "127.0.0.1"
    # The outgoing copy of the same packet on loopback is ignored, not recorded twice.
    assert counters["ignored_not_for_host"] >= 1


def test_capture_error_is_friendly():
    with pytest.raises(CaptureError):
        open_socket("no-such-interface-xyz")


def test_port_state_says_what_a_syn_finds():
    pipeline, _ = make()
    sniffer = SynSniffer(pipeline, [], {"listener": [80], "tarpit/ssh": [22]})
    for port in (80, 22, 3306):
        sniffer.handle(ipv4(tcp_header(dst_port=port)), address())
    states = [pipeline.queue.get_nowait().to_dict()["detail"]["port_state"] for _ in range(3)]
    assert states == ["open", "tarpit", "closed"]
