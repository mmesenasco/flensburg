"""SIP requests read from UDP on any port."""

import base64
import json

from test_console_v2 import make_web, rec

from flensburg.console.sip import identity, parse, shape

SRC = "192.0.2.44"


def invite(call="1187263-991@192.0.2.44", branch="z9hG4bK-524287-1---abc", ua="pplsip",
           method="INVITE"):
    return (f"{method} sip:10000@203.0.113.5 SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {SRC}:5070;branch={branch};rport\r\n"
            "Max-Forwards: 70\r\n"
            f"From: <sip:100@{SRC}>;tag=1\r\nt: <sip:10000@203.0.113.5>\r\n"
            f"Call-ID: {call}\r\nCSeq: 1 {method}\r\nContact: <sip:100@{SRC}:5070>\r\n"
            f"User-Agent: {ua}\r\nContent-Length: 0\r\n\r\n").encode()


def udp(seq, data, port=5062):
    r = rec(seq, ip=SRC, port=port, kind="udp")
    r["src_port"], r["proto"] = 5070, "udp"
    r["detail"] = {"length": len(data), "truncated": False,
                   "bytes_b64": base64.b64encode(data).decode()}
    return r


def test_fields():
    s = parse(invite())
    assert (s["method"], s["extension"], s["via"]) == ("INVITE", "10000", SRC)
    assert s["user_agent"] == "pplsip" and s["to"] == "<sip:10000@203.0.113.5>"  # compact "t:"
    assert s["complete"]


def test_shapes_ignore_values():
    assert shape("1187263-991@192.0.2.44") == shape("55-10@198.51.100.1") == "dig-dig@host"
    assert shape("a1b2c3d4-1234") == shape("ffffffff-abcd") == "hex8-hex4"


def test_a_cut_request_makes_no_fingerprint():
    s = parse(invite()[:200])
    assert s["method"] == "INVITE" and not s["complete"] and identity(s) == []


def test_garbage_and_responses_are_not_requests():
    for data in (b"", b"\x00\xff", b"SIP/2.0 200 OK\r\n\r\n", b"INVITE me to dinner\r\n",
                 b"GET / HTTP/1.1\r\n\r\n"):
        assert parse(data) is None
    for cut in range(0, 400, 7):
        parse(invite()[:cut])


def test_hub(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.publish("vps", udp(1, invite()))
    a = json.loads(hub.buffer[-1])
    assert a["x"].startswith("SIP INVITE sip:10000@203.0.113.5 · pplsip")
    assert a["bs"] == {"type": "scan", "service": "sip", "name": "SIP on port 5062"}
    assert {"probe:sip-invite", "tool:pplsip", "activity:udp-scan"} <= set(a["tg"])
    assert ["via", f"{SRC} (the sender itself)"] in a["dx"]["fields"]
    hub.publish("vps", udp(2, invite(call="7-1@192.0.2.44", branch="z9hG4bK-1-22---xyz")))
    assert json.loads(hub.buffer[-1])["ci"] == a["ci"]  # same tool, other values
    hub.publish("vps", udp(3, invite(ua="friendly-scanner", method="OPTIONS"), port=5060))
    b = json.loads(hub.buffer[-1])
    assert "tool:sipvicious" in b["tg"] and b["ci"] != a["ci"]


def test_sip_answers_are_reflection(tmp_path):
    hub, _ = make_web(tmp_path)
    r = udp(1, b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP x\r\n\r\n", port=40000)
    r["src_port"] = 5060
    hub.publish("vps", r)
    assert json.loads(hub.buffer[-1])["bs"]["type"] == "reflection"
