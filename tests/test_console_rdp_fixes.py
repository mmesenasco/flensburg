"""Point fixes: RDP double events, services as connection count, ECN fingerprint, NAT wording,
accepted/rejected logins and policy, and RDP recon not mapped to brute force."""

from flensburg.console import attack
from flensburg.console.correlate import Correlator, source_port_habit, tcp_fingerprint
from flensburg.console.intel import credentials
from flensburg.console.tags import event_tags
from flensburg.pipeline import Pipeline

T = 1_800_000_000.0


def test_rdp_recon_is_not_brute_force():
    d = {"module": "rdp", "logtype": 14001, "logline": {"COOKIE": "anonymous"}}
    assert credentials("decoy", d) == []  # the cookie is not a credential
    tags = event_tags({"k": "decoy", "d": d})
    assert "activity:spoofed-source" not in tags
    assert "T1110.001" not in attack.techniques(tags, "decoy")
    assert "T1595.002" in attack.techniques(tags, "decoy")  # reconnaissance


def test_services_count_connections_not_credentials():
    corr = Correlator(10 ** 9)
    for i in range(30):
        corr.observe({"ip": "5.5.5.5", "t": T + i, "k": "decoy", "a": "vps", "dp": 3389,
                      "d": {"module": "rdp", "logtype": 14001, "logline": {"COOKIE": "x"}}}, T + i)
    prof = corr.profile("5.5.5.5")
    assert prof["services"].get("rdp") == 30  # connections, not the (zero) credential attempts


def test_ecn_flags_are_part_of_the_fingerprint():
    plain = tcp_fingerprint({"ttl": 54, "window": 42425, "tcp_options": "", "flags": "S"})
    ecn = tcp_fingerprint({"ttl": 54, "window": 42425, "tcp_options": "", "flags": "SEC"})
    assert plain[0] != ecn[0] and "ECN" in ecn[1]


def test_kernel_wide_ports_read_as_nat_not_zmap():
    ports = [12298, 55000, 13277, 61000, 26126, 3000, 58000]
    assert source_port_habit(ports)["habit"] == "random"  # scanner reading: zmap
    assert source_port_habit(ports, kernel=True)["habit"] == "nat"  # complete connections: NAT


def test_rejected_logins_and_policy():
    corr = Correlator(10 ** 9)
    corr.observe({"ip": "203.0.113.5", "t": T, "k": "session", "a": "vps", "dp": 23,
                  "d": {"commands": ["uname -a"], "logged_in": True, "login_policy": "listed",
                        "accepted": ["888888", "888888"],
                        "logins": [["root", "12341234"], ["888888", "888888"]]}}, T)
    # credentials seen in the session attempts feed s.creds via the cr path; here we assert the
    # profile exposes the policy and the accepted pair.
    prof = corr.profile("203.0.113.5")
    assert prof["login_policy"] == "listed"
    assert prof["accepted"][0][:2] == ["888888", "888888"]


def test_opencanary_drops_empty_rdp_duplicate():
    from flensburg.opencanary import to_record
    pipe = Pipeline("s", 10, [])
    cookie = {"logtype": 14001, "src_host": "9.9.9.9", "src_port": 5000, "dst_port": 3389,
              "logdata": {"COOKIE": "anonymous"}}
    empty = {"logtype": 14001, "src_host": "9.9.9.9", "src_port": 5000, "dst_port": 3389,
             "logdata": {"USERNAME": None}}
    assert to_record(cookie, pipe, True) is not None
    assert to_record(empty, pipe, True) is None  # the all-null companion event is dropped
