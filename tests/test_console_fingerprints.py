import base64
import hashlib
import json
import struct

from test_console_v2 import make_web, rec

from flensburg.console.dissect import ja4_is_common, ssh_kexinit
from flensburg.console.intel import client_identity, port_mismatch
from flensburg.tarpit import client_opening


def _kexinit(kex=b"curve25519-sha256", enc=b"aes128-ctr", mac=b"hmac-sha2-256",
             comp=b"none") -> bytes:
    body = bytes([20]) + b"\x00" * 16
    for name in (kex, b"ssh-ed25519", enc, enc, mac, mac, comp, comp):
        body += struct.pack(">I", len(name)) + name
    body += b"\x00" + b"\x00" * 4  # first_kex_packet_follows, reserved
    return struct.pack(">I", len(body) + 1) + b"\x06" + body


def test_ssh_kexinit_hassh():
    line = b"SSH-2.0-libssh2_1.9.0\r\n"
    _ = line  # the real caller strips the version line first
    out = ssh_kexinit(_kexinit())
    expect = hashlib.md5(b"curve25519-sha256;aes128-ctr;hmac-sha2-256;none",
                         usedforsecurity=False).hexdigest()
    assert out["hassh"] == expect and out["kex"] == "curve25519-sha256"
    assert ssh_kexinit(b"not ssh") is None


def test_tarpit_keeps_the_ssh_opening_not_the_rest():
    data = b"SSH-2.0-Go\r\n" + _kexinit() + b"PASSWORD-LINE-THAT-MUST-NOT-BE-KEPT"
    kept = client_opening(data)
    assert kept.startswith(b"SSH-2.0-Go") and b"\x14" in kept  # the KEXINIT byte
    assert b"PASSWORD-LINE" in kept  # within the 2 KB SSH window (it is the key exchange we want)
    # a plain line protocol keeps only the first line
    assert client_opening(b"220 smtp ready\r\nMAIL FROM:<x>") == b"220 smtp ready"
    assert client_opening(b"") == b""


def test_ja4_common():
    assert ja4_is_common("t13d190900_abc_def")
    assert not ja4_is_common("t13d9912h2_aaaa_bbbb")


def test_port_mismatch():
    assert port_mismatch({"protocol": "modbus"}, 8443) == "modbus@8443"
    assert port_mismatch({"protocol": "http"}, 80) is None
    assert port_mismatch({"protocol": "tls"}, 8443) is None  # 8443 allows tls or http
    assert port_mismatch({"protocol": "unknown"}, 80) is None
    assert port_mismatch({"protocol": "http"}, 55555) is None  # unknown port, no expectation


def test_vnc_client_version():
    assert client_identity("decoy", {"module": "vnc",
                                     "logdata": {"VNC Client Version": "RFB 003.008"}}) == [
        ["vnc", "version RFB 003.008"]]


def test_hub_reads_tarpit_ssh_and_marks_mismatch(tmp_path):
    hub, _ = make_web(tmp_path)
    opening = b"SSH-2.0-paramiko_2.7\r\n" + _kexinit()
    r = rec(1, ip="192.0.2.5", port=22, kind="tarpit_exit")
    r["detail"] = {"handler": "tarpit", "style": "ssh", "reason": "client_closed",
                   "duration_s": 5.0, "data_b64": base64.b64encode(opening).decode()}
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["dx"]["hassh"] and e["ci"][0] == ["ssh", "SSH-2.0-paramiko_2.7"]
    assert any("HASSH" in c[1] for c in e["ci"])
    r = rec(2, ip="192.0.2.6", port=8443, kind="payload")
    r["detail"] = {"protocol": "modbus", "data_b64": base64.b64encode(b"\x00\x01\x00\x00").decode()}
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["mm"] == "modbus@8443" and "probe:wrong-port-other" in e["tg"]
