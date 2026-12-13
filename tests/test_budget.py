"""Memory budget under load (run with ``pytest -m budget``).

A child process pushes a burst of synthetic SYN packets from many sources through the real
capture handler, pipeline, summarizer, scanner table and archive, and reports its peak RSS. The
sensor must stay under its configured budget (``budget.memory_mb``, 256 MB by default).
"""

import json
import subprocess
import sys
import textwrap

import pytest

BUDGET_MB = 256

SCRIPT = textwrap.dedent('''
    import json, random, resource, sys, tempfile, time
    from pathlib import Path
    sys.path.insert(0, sys.argv[1])
    from packetgen import ipv4, tcp_header
    from flensburg.archive import Archive
    from flensburg.packets import ETH_P_IP
    from flensburg.pipeline import Pipeline
    from flensburg.sniffer import SynSniffer
    from flensburg.summary import ScannerTable, Summarizer

    PACKETS, SOURCES = 400_000, 120_000
    rnd = random.Random(7)
    sources = [f"{rnd.randint(1, 223)}.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}."
               f"{rnd.randint(1, 254)}" for _ in range(SOURCES)]
    with tempfile.TemporaryDirectory() as tmp:
        archive = Archive(Path(tmp), 7, 2 * 1024**3)
        pipeline = Pipeline("budget", 50_000, [archive])
        table = ScannerTable()
        summarizer = Summarizer(pipeline, 300, 50_000, 64, table)
        pipeline.observers.append(summarizer.observe)
        sniffer = SynSniffer(pipeline, [8843])
        address = ("eth0", ETH_P_IP, 0, 1, b"")
        started = time.monotonic()
        for i in range(PACKETS):
            packet = ipv4(tcp_header(src_port=1024 + i % 60000, dst_port=1 + i % 1000),
                          src=sources[i % SOURCES])
            sniffer.handle(packet, address)
            if pipeline.queue.qsize() >= 10_000:
                pipeline.drain()
        pipeline.drain()
        summarizer.close_window()
        pipeline.drain()
        archive.close()
        elapsed = time.monotonic() - started
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(json.dumps({"peak_mb": round(peak_mb, 1), "packets": PACKETS,
                      "per_s": round(PACKETS / elapsed), "scanners": len(table),
                      "counters": dict(pipeline.counters)}))
''')


@pytest.mark.budget
def test_memory_stays_within_budget(tmp_path):
    tests_dir = str(__import__("pathlib").Path(__file__).parent)
    out = subprocess.run([sys.executable, "-c", SCRIPT, tests_dir], capture_output=True,
                         text=True, timeout=600, check=True).stdout
    result = json.loads(out.strip().splitlines()[-1])
    print(result)
    assert result["counters"].get("dropped_queue_full", 0) == 0
    assert result["counters"]["summary_sources_untracked"] > 0  # the source cap is exercised
    assert result["scanners"] > 0
    assert result["peak_mb"] < BUDGET_MB, result
