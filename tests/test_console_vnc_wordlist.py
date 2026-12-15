"""The optional VNC wordlist: dedup, the background crack, and attaching to the source."""

import asyncio

import pytest

from flensburg.console.correlate import Correlator
from flensburg.console.vnc import HAVE_FAST_DES, VncCracker, encrypt_block, subkeys, vnc_key

CH = bytes(range(16))


def response(password: str) -> str:
    keys = subkeys(vnc_key(password))
    return (encrypt_block(CH[:8], keys) + encrypt_block(CH[8:], keys)).hex()


pytestmark = pytest.mark.skipif(not HAVE_FAST_DES, reason="cryptography not installed")


def test_dedup_on_eight_characters_and_cap():
    c = VncCracker()
    # "password1" and "password2" share the first 8 characters.
    assert c.load_dictionary(["password1", "password2", "admin", ""], 100) == 2
    assert c.load_dictionary(["a", "b", "c", "d"], 2) == 2  # cap


def test_wordlist_recovers_what_candidates_miss():
    c = VncCracker()
    assert c.crack(CH.hex(), response("s3cr3t")) is None  # not a default, not learned
    c.load_dictionary(["letmein", "s3cr3t", "hunter2"], 1000)
    assert c.crack_dictionary(CH.hex(), response("s3cr3t")) == "s3cr3t"
    assert c.cracked_dict == 1
    assert c.crack_dictionary(CH.hex(), response("nope")) is None


def test_background_crack_attaches_to_source():
    corr = Correlator(10 ** 9)
    corr.observe({"ip": "198.51.100.7", "t": 1000.0, "k": "decoy", "a": "vps", "dp": 5900,
                  "d": {"module": "vnc"}, "cr": [["vnc", None, None]]}, 1000.0)
    assert corr.sources["198.51.100.7"].blind_creds == 1
    c = VncCracker()
    c.load_dictionary(["s3cr3t"], 100)
    found = c.crack_dictionary(CH.hex(), response("s3cr3t"))
    assert found == "s3cr3t"
    assert corr.record_vnc_password("198.51.100.7", found, 1001.0)
    s = corr.sources["198.51.100.7"]
    assert s.blind_creds == 0 and (None, "s3cr3t") in s.creds
    assert corr.record_vnc_password("10.0.0.1", "x", 1.0) is False  # unknown source


def test_without_cryptography_dictionary_is_skipped(monkeypatch):
    import flensburg.console.vnc as vncmod
    monkeypatch.setattr(vncmod, "HAVE_FAST_DES", False)
    c = VncCracker()
    assert c.load_dictionary(["a", "b"], 100) == 0 and c.dictionary_skipped == 2
    assert c.crack_dictionary(CH.hex(), response("a")) is None


def test_hub_enqueues_on_miss(tmp_path):
    from test_console_v2 import make_web, rec

    hub, _ = make_web(tmp_path)
    hub.vnc.load_dictionary(["s3cr3t"], 100)
    hub.vnc_queue = asyncio.Queue(maxsize=10)
    hub.vnc_dict_cap = 60
    r = rec(1, ip="203.0.113.9", port=5900, kind="decoy")
    r["src_port"] = 40000
    r["detail"] = {"module": "vnc", "logtype": 12001,
                   "logdata": {"VNC Server Challenge": CH.hex(),
                               "VNC Client Response": response("s3cr3t"),
                               "VNC Password": "<Password was not in the common list>"}}
    hub.publish("vps", r)
    assert hub.vnc_queue.qsize() == 1
    ip, ch, resp, t = hub.vnc_queue.get_nowait()
    assert ip == "203.0.113.9" and hub.vnc.crack_dictionary(ch, resp) == "s3cr3t"
