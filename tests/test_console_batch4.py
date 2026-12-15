"""Protocol recognition before login, Redis/Mongo probes, targeted-alert guard."""

import base64

from test_console_v2 import make_web

from flensburg.config import ShellConfig
from flensburg.console.intel import credentials, misdirected, session_probe
from flensburg.shell import other_protocol


def payload(data: bytes, protocol="unknown"):
    return {"protocol": protocol, "data_b64": base64.b64encode(data).decode()}


def test_redis_and_mongo_probes_are_not_logins():
    assert misdirected("*1\r\n$4\r\nPING\r\n") == "wrong-port-redis"
    assert misdirected("INFO\r\n") == "wrong-port-redis"
    assert misdirected("admin") is None and misdirected("info") is None
    mongo = b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00rest"
    assert misdirected(mongo.decode("latin-1")) == "wrong-port-mongo"
    # In a shell session, a Redis command where the login goes is a probe, not a credential.
    sess = {"protocol": "telnet", "logins": [["*1\r\n$7\r\nCOMMAND\r\n", ""]]}
    assert credentials("session", sess) == []
    assert session_probe(sess) == "wrong-port-redis"


def test_shell_recognises_other_protocols():
    assert other_protocol("GET / HTTP/1.1") == "http"
    assert other_protocol("CONNECT icanhazip.com:443 HTTP/1.1") == "http"
    assert other_protocol("SSH-2.0-Go") == "ssh"
    assert other_protocol("\x16\x03\x01\x00hello") == "tls"
    assert other_protocol("*2\r") == "redis"
    assert other_protocol("root") is None and other_protocol("admin") is None


def test_accept_rejects_overlong_or_binary_credentials():
    from flensburg.shell import Shells

    sh = Shells.__new__(Shells)
    sh.cfg = ShellConfig(login="any")
    sh.accepted = set()
    assert sh._accept("root", "x", 0)
    assert not sh._accept("x" * 70, "y", 0)        # user too long
    assert not sh._accept("root", "p" * 70, 0)     # password too long
    assert not sh._accept("root", "p\x01q", 0)     # control byte in password


def test_targeted_alert_ignores_probe_shaped_credentials(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.cred_tokens = ["racknerd"]
    # A CONNECT banner carrying a token is not a password made for this antenna.
    e = {"ip": "203.0.113.9", "t": 1.0,
         "cr": [["telnet", None, "CONNECT racknerd.example:443 HTTP/1.1"]]}
    assert hub._targeted(e) is False
    e = {"ip": "203.0.113.9", "t": 1.0, "cr": [["telnet", "root", "racknerd-secret"]]}
    assert hub._targeted(e) is True
