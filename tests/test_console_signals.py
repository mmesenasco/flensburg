"""Signals that mean something: what is new, what is a login, which tool it was."""

import json
import time

import pytest
from test_console_repeats import IP, console, payload, session
from test_console_v2 import rec

from flensburg.console.config import MemoryConfig
from flensburg.console.correlate import Correlator
from flensburg.console.dissect import source_port_habit
from flensburg.console.memory import DAY, LongMemory
from flensburg.protocols import classify

FOX = (b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\nhostName=s:xpvm\n"
       b"app.name=s:Workbench\napp.version=s:3.7.44\nbrandId=s:vykon\n};;\n")
S7 = bytes.fromhex("0300001611e00000001400c1020100c2020200c0010a")


def rdp(name):
    return (bytes.fromhex("0300002a25e00000000000") + b"Cookie: mstshash=" + name + b"\r\n"
            + bytes.fromhex("0100080003000000"))


@pytest.mark.parametrize(("data", "protocol"), [
    (FOX, "fox"), (S7, "s7"), (b"l\x00\x0b\x00" + b"\x00" * 8, "x11"),
    (b"B\x00\x00\x0b" + b"\x00" * 8, "x11"),
    (bytes.fromhex("0600ff07000000000000000000092018c88100388e04b5"), "ipmi"),
    (rdp(b""), "rdp"), (rdp(b"admin"), "rdp"),
    (bytes.fromhex("030000130ee000000000000100080003000000"), "tpkt")])
def test_protocols(data, protocol):
    assert classify(data, 443)[0] == protocol
    for cut in range(len(data)):
        classify(data[:cut], 443)


def test_fields():
    f = classify(FOX)[1]
    assert (f["fox_app"], f["fox_brand"], f["fox_host"]) == ("Workbench", "vykon", "xpvm")
    assert classify(S7)[1]["dst_tsap"] == "0200"


def test_an_rdp_cookie_is_no_login(tmp_path):
    hub = console(tmp_path)
    for i, name in enumerate((b"", b"admin"), 1):
        hub.publish("vps", payload(i, rdp(name), 3389, protocol="rdp"))
        e = json.loads(hub.buffer[-1])
        assert "cr" not in e and "activity:login" not in e["tg"]
        assert ("ci" in e) == bool(name)
    hub.publish("vps", payload(3, S7, 443, protocol="tpkt"))  # from an older antenna
    e = json.loads(hub.buffer[-1])
    assert e["d"]["protocol"] == "s7" and "dx" not in e


def test_lzr_signs_its_work(tmp_path):
    hub = console(tmp_path)
    mqtt = b"\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03LZR"
    oracle = b"(DESCRIPTION=(CONNECT_DATA=(CID=(PROGRAM=lzrORA)(HOST=x)(USER=y))))"
    head = (len(oracle) + 8).to_bytes(2, "big") + b"\x00\x00\x01\x00\x00\x00"
    for i, data in enumerate((mqtt, head + oracle), 1):
        hub.publish("vps", payload(i, data, 443))
        assert "tool:lzr" in json.loads(hub.buffer[-1])["tg"]
    assert hub.correlator.profile(IP)["verdict"] == "unknown"  # it only asked


def test_new_is_said_once_and_only_of_new_things(tmp_path):
    hub = console(tmp_path)
    hub.memory = LongMemory(MemoryConfig(), tmp_path)
    hub.memory.started_day = int(time.time() // DAY) - 10
    hub.publish("vps", rec(1, ip=IP))
    assert "new" in json.loads(hub.buffer[-1])["why"]
    hub.publish("vps", rec(2, ip=IP, port=80))
    assert "new" not in json.loads(hub.buffer[-1]).get("why", [])

    def commands(seq, *cmds):
        r = session(seq)
        r["detail"]["commands"] = list(cmds)
        hub.publish("vps", r)
        return [w for w in json.loads(hub.buffer[-1])["why"] if w.startswith("newpattern")]

    assert not commands(3, "enable", "system", "shell")
    assert commands(4, "enable", "uname -a", "cat /proc/cpuinfo", "free")
    assert not commands(5, "enable", "cat /proc/cpuinfo")  # the same with steps left out
    assert commands(6, "cat /proc/cpuinfo", "uname -a")  # another order is another script


def test_ports_in_order_mean_different_things():
    ports = list(range(20469, 20480))
    assert source_port_habit(ports)["habit"] == "counted"  # hand-made SYNs
    corr = Correlator(10 ** 9)
    for i, sp in enumerate(ports):
        options, window = (("M1460,S,T,N,W7", 50578), ("M1448,S,T,N,W4", 14480))[i % 2]
        corr.observe({"ip": IP, "t": 1e9 + i, "k": "syn", "a": "vps", "dp": 2323, "sp": sp,
                      "d": {"ttl": 40, "window": window, "tcp_options": options}}, 1e9 + i)
    assert corr.profile(IP)["source_ports_kernel"]["habit"] == "nat-sequential"


def test_vnc_passwords_end_at_eight_characters():
    from flensburg.console.intel import credentials
    d = {"module": "vnc", "logdata": {"VNC Password": "administrator", "VNC Client Response": "x"}}
    assert credentials("decoy", d) == [["vnc", None, "administ"]]


def test_a_decoys_time_is_when_it_happened(tmp_path):
    hub = console(tmp_path)
    r = rec(1, ip=IP, port=5900, kind="decoy")
    r["ts"] = "2026-12-21T21:56:27.900Z"
    r["detail"] = {"module": "vnc", "decoy_time": "2026-12-21 21:56:27.262000"}
    hub.publish("vps", r)
    r = {**r, "seq": 2, "detail": {"module": "vnc", "decoy_time": "2026-12-20 10:00:00"}}
    hub.publish("vps", r)  # a clock that is a day off is not believed
    times = [json.loads(x)["t"] for x in hub.buffer]
    assert round(times[1] - times[0], 3) == 0.638


def test_network_country(tmp_path):
    from flensburg.console.asn import AsnFallback
    table = AsnFallback(tmp_path)
    table.parse(["3221225984\t3221226239\t64500\tDE\tExample GmbH",
                 "3221226240\t3221226495\t64501\tNone\tOther"])
    assert table.get("192.0.2.1") == (64500, "Example GmbH")
    assert table.country("192.0.2.1") == "DE"
    assert table.country("192.0.3.1") is None and table.country("10.0.0.1") is None
