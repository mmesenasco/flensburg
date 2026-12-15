import asyncio
import json

from test_console_correctness import decoy
from test_console_ripe import ANSWERS
from test_console_v2 import FakeResponse, make_web, rec

from flensburg.console.alerts import Alerts
from flensburg.console.config import AlertConfig, LookupConfig
from flensburg.console.hub import logtype_name, scanner_name, short_detail
from flensburg.console.intel import credentials
from flensburg.console.lookup import Lookups
from flensburg.console.vnc import VncCracker, encrypt_block, subkeys, vnc_key

CHALLENGE = bytes(range(16))
T = 1_800_000_000.0


def vnc_response(password: str, challenge: bytes = CHALLENGE) -> str:
    keys = subkeys(vnc_key(password))
    return (encrypt_block(challenge[:8], keys) + encrypt_block(challenge[8:], keys)).hex()


def vnc_decoy(password_field: str, response: str) -> dict:
    return {"handler": "opencanary", "module": "vnc", "logtype": 12001,
            "logdata": {"VNC Server Challenge": CHALLENGE.hex(),
                        "VNC Client Response": response,
                        "VNC Password": password_field}}


def test_des_known_answer():
    key = bytes.fromhex("133457799BBCDFF1")
    assert encrypt_block(bytes.fromhex("0123456789ABCDEF"), subkeys(key)).hex() == \
        "85e813540f0ab405"


def test_vnc_cracker_finds_learned_and_default_passwords():
    cracker = VncCracker()
    assert cracker.crack(CHALLENGE.hex(), vnc_response("hunter42")) is None
    cracker.learn("hunter42")
    assert cracker.crack(CHALLENGE.hex(), vnc_response("hunter42")) == "hunter42"
    # VNC uses only the first eight characters.
    cracker.learn("longpassword")
    assert cracker.crack(CHALLENGE.hex(), vnc_response("longpass")) in ("longpass", "longpassword")
    assert cracker.crack("zz", "00") is None


def test_vnc_decoy_is_a_login():
    d = vnc_decoy("<Password was not in the common list>", vnc_response("x"))
    assert credentials("decoy", d) == [["vnc", None, None]]
    d = vnc_decoy("password", vnc_response("password"))
    assert credentials("decoy", d) == [["vnc", None, "password"]]
    # A VNC record with no authentication (only the version) is no login.
    assert credentials("decoy", {"module": "vnc", "logdata": {"VNC Client Version": "3.8"}}) == []


def test_hub_recovers_vnc_password_seen_elsewhere(tmp_path):
    hub, _ = make_web(tmp_path)
    r = rec(1, ip="192.0.2.30", port=2121, kind="decoy")
    r["detail"] = decoy("ftp", USERNAME="admin", PASSWORD="s3cretpw")
    hub.publish("vps", r)
    r = rec(2, ip="192.0.2.31", port=5900, kind="decoy")
    r["detail"] = vnc_decoy("<Password was not in the common list>", vnc_response("s3cretpw"))
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["cr"] == [["vnc", None, "s3cretpw"]] and e["vp"] == 1
    assert "activity:login" in e["tg"]
    assert e["x"] == "vnc login attempt"


def test_vnc_cracking_is_capped_per_source(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.vnc.learn("s3cretpw")
    for i in range(hub.VNC_TRIES_PER_HOUR + 3):
        r = rec(10 + i, ip="192.0.2.32", port=5900, kind="decoy")
        r["detail"] = vnc_decoy("<x>", vnc_response("s3cretpw"))
        hub.publish("vps", r)
    found = [json.loads(x).get("cr") for x in hub.buffer]
    cracked = sum(1 for c in found if c and c[0][2] == "s3cretpw")
    assert cracked == hub.VNC_TRIES_PER_HOUR


def test_logtype_names():
    assert logtype_name(12001) == "login attempt" and logtype_name("14001") == "connection"
    assert logtype_name(99999) == "99999" and logtype_name(None) == ""
    rdp = {"kind": "decoy", "detail": {"module": "rdp", "logtype": 14001}}
    assert short_detail(rdp) == "rdp connection"


def test_generic_scanner_groups_take_the_network_name():
    assert scanner_name("scanners", {"org": "MODAT B.V."}) == "modat"
    assert scanner_name("scanners", None) == "unnamed scanner"
    assert scanner_name("censys", {"org": "whatever"}) == "censys"


class PartialSession:
    def get(self, url, params=None, **kwargs):
        name = url.split("/data/")[1].split("/")[0]
        if name == "abuse-contact-finder":
            return FakeResponse(500, {})
        return FakeResponse(200, ANSWERS[name])


def test_ripestat_shows_what_arrived():
    lk = Lookups(LookupConfig())
    out = asyncio.run(lk.ripestat(PartialSession(), "8.8.8.8"))
    assert out["prefix"] == "198.51.100.0/24" and out["abuse"] == []
    assert "abuse-contact-finder" in out["missing"][0]
    assert "8.8.8.8" not in lk.ripe_cache  # asked again next time


def test_port_spike_from_one_source_is_quiet():
    cfg = AlertConfig(warmup_min=0, spike_min=20, new_data_port=False)
    a = Alerts(cfg, 86400)
    out = []
    for i in range(30):
        out += a.observe({"t": T + i, "ip": "192.0.2.40", "k": "syn", "dp": 8728}, T + i)
    assert not [x for x in out if x["type"] == "port_spike"] and a.spikes_one_source == 1
    a = Alerts(cfg, 86400)
    for i in range(30):
        out += a.observe({"t": T + i, "ip": f"192.0.2.{i}", "k": "syn", "dp": 8728}, T + i)
    spikes = [x for x in out if x["type"] == "port_spike"]
    assert spikes and "sources, the busiest" in spikes[0]["detail"]


def test_new_tag_is_not_a_surge(tmp_path):
    from flensburg.console.config import MemoryConfig
    from flensburg.console.memory import LongMemory, day_of

    m = LongMemory(MemoryConfig(), tmp_path)
    today = day_of(T)
    m.started_day = today - 5
    for i in range(20):
        m.tag_members.setdefault(("brand-new", today), set()).add(f"192.0.2.{i}")
    rows = {r["tag"]: r for r in m.trends(T)}
    assert rows["brand-new"]["new"] and not rows["brand-new"]["spike"]
