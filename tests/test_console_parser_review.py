"""Fixes from reviewing the AI-prompt output: proxy tests, echo markers, rhythm, DROP."""

import base64

from flensburg.console.actors import Actors
from flensburg.console.correlate import Correlator, rhythm
from flensburg.console.intel import (
    credentials,
    match_exploits,
    session_probe,
)
from flensburg.console.tags import event_tags, intent, verdict

T = 1_800_000_000.0


def payload(data: bytes, protocol="http"):
    return {"protocol": protocol, "data_b64": base64.b64encode(data).decode()}


def test_http_connect_is_a_proxy_test_not_a_login():
    # A CONNECT typed into Telnet where the user name goes.
    sess = {"protocol": "telnet", "logged_in": False,
            "logins": [["CONNECT icanhazip.com:443 HTTP/1.1", ""]]}
    assert credentials("session", sess) == []  # not a credential
    assert session_probe(sess) == "open-proxy-http"
    # And as a listener payload.
    sigs = [s.id for s in match_exploits(payload(b"CONNECT api.ipinfo.io:443 HTTP/1.1\r\n"), None)]
    assert sigs == ["open-proxy-http"]
    # A real login still counts.
    ok = {"protocol": "telnet", "logged_in": True, "logins": [["root", "xc3511"]]}
    assert credentials("session", ok) == [["telnet", "root", "xc3511"]]


def test_proxy_test_maps_to_proxy_technique():
    e = {"k": "session", "d": {"logins": [["CONNECT icanhazip.com:443 HTTP/1.1", ""]]}}
    # The probe signature is added by the hub; here check the tag → technique mapping.
    from flensburg.console import attack
    assert attack.for_tag("probe:open-proxy-http") == ("T1090",)


def test_short_hex_echo_is_a_check_not_a_loader():
    from flensburg.console.families import match
    marker = "/bin/busybox echo -e '\\x59\\x54\\x56\\x4a\\x45\\x47'"
    assert not any(t == "technique:echo-loader" for t, _ in match(marker))
    loader = "echo -ne '\\x7f\\x45\\x4c\\x46\\x01\\x01\\x01\\x00\\x00\\x00' > /tmp/.x"
    assert any(t == "technique:echo-loader" for t, _ in match(loader))


def test_reading_the_elf_header_is_arch_discovery():
    from flensburg.console import attack
    from flensburg.console.families import match
    for cmd in ("dd bs=52 count=1 if=/bin/ls", "cat /bin/ls|head -n 1",
                "hexdump -e '16/1 \"%c\"' -n 52 /bin/ls"):
        assert any(t == "technique:arch-probe" for t, _ in match(cmd)), cmd
    assert attack.for_tag("technique:arch-probe") == ("T1082",)


def test_rhythm_is_measured_between_connections():
    times, conns, t = [], [], 0.0
    for _ in range(8):
        times.append(t)            # the SYN
        times.append(t + 0.5)      # the session half a second later
        conns.append(t + 0.5)
        t += 28.8
    assert rhythm(times)["median_s"] < 1      # every record: the SYN→session gap
    assert rhythm(times, conns)["median_s"] == 28.8  # connections: the real gap


def test_spamhaus_drop_is_malicious():
    assert intent("network:drop") == "malicious"
    e = {"k": "syn", "ip": "203.0.113.1", "i": ["spamhaus-drop"]}
    tags = event_tags(e)
    assert "network:drop" in tags and verdict(tags) == "malicious"
    # A research scanner in DROP is still suspicious, not benign.
    assert verdict(["network:drop", "actor:censys"], research="censys") == "suspicious"


def test_credentials_unknown_counted():
    corr = Correlator(10 ** 9)
    for i in range(1410):
        corr.observe({"ip": "198.51.100.9", "t": T + i, "k": "decoy", "a": "vps", "dp": 5900,
                      "d": {"module": "vnc"}, "cr": [["vnc", None, None]]}, T + i)
    corr.observe({"ip": "198.51.100.9", "t": T + 2000, "k": "decoy", "a": "vps", "dp": 5900,
                  "d": {"module": "vnc"}, "cr": [["vnc", None, "root"]]}, T + 2000)
    d = Actors(corr).dossier(["198.51.100.9"], {})
    assert d["credentials_unknown"] == 1410
    assert d["credentials"] == [[None, "root", 1]]  # the one recovered, not the blanks
