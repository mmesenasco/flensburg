"""Blocked-bot detection, simultaneous-start cohorts, and tarpit-timeout fingerprint."""

from flensburg.console.actors import Actors
from flensburg.console.correlate import Analysis, Correlator, tarpit_timeouts

T = 1_800_000_000.0


def test_tarpit_timeouts_find_the_clusters():
    durations = [128, 135, 140, 131, 1030, 1045, 1038]  # two groups, as the Nanjing bot
    out = tarpit_timeouts(durations)
    assert out["visits"] == 7
    assert any(100 < v < 200 for v in out["timeouts"])
    assert any(1000 < v < 1100 for v in out["timeouts"])
    assert tarpit_timeouts([1, 2]) is None


def test_blocked_at_tarpit_banner():
    corr = Correlator(10 ** 9)
    for i in range(40):
        corr.observe({"ip": "192.0.2.1", "t": T + i, "k": "tarpit_enter", "a": "vps", "dp": 22},
                     T + i)
    s = corr.sources["192.0.2.1"]
    st = corr.stuck_step(s)
    assert st and st["step"] == "tarpit-banner" and st["count"] == 40
    agg = corr.blocked()
    assert agg and agg[0]["step"] == "tarpit-banner" and agg[0]["sources"] == 1


def test_blocked_at_rdp_handshake():
    corr = Correlator(10 ** 9)
    for i in range(40):
        corr.observe({"ip": "5.5.5.5", "t": T + i, "k": "decoy", "a": "vps", "dp": 3389,
                      "d": {"module": "rdp", "logline": {"COOKIE": "x"}}}, T + i)
    st = corr.stuck_step(corr.sources["5.5.5.5"])
    assert st and st["step"] == "rdp-handshake"


def test_simultaneous_start_links_a_cohort():
    corr = Correlator(10 ** 9)
    fp = {"ttl": 54, "window": 5808, "tcp_options": "M1452,S,T,N,W1"}
    # Two sources, same fingerprint, first-seen 0.3 s apart: launched together.
    corr.observe({"ip": "122.97.214.210", "t": T, "k": "syn", "a": "vps", "dp": 23,
                  "sp": 40000, "d": fp}, T)
    corr.observe({"ip": "122.97.209.249", "t": T + 0.3, "k": "syn", "a": "vps", "dp": 23,
                  "sp": 40001, "d": fp}, T + 0.3)
    cohorts = corr.cohorts()
    assert cohorts and sorted(cohorts[0][1]) == ["122.97.209.249", "122.97.214.210"]
    actors = Actors(corr)
    groups = Analysis.group_campaigns(actors.campaign_input(0, T + 100), 2)
    assert groups and len(groups[0]["members"]) == 2


def test_distant_starts_are_not_a_cohort():
    corr = Correlator(10 ** 9)
    fp = {"ttl": 54, "window": 5808, "tcp_options": "M1452,S,T,N,W1"}
    corr.observe({"ip": "1.1.1.1", "t": T, "k": "syn", "a": "vps", "dp": 23, "sp": 1, "d": fp}, T)
    corr.observe({"ip": "2.2.2.2", "t": T + 600, "k": "syn", "a": "vps", "dp": 23, "sp": 2,
                  "d": fp}, T + 600)
    assert corr.cohorts() == []  # 10 minutes apart: not launched together


def _vnc_bot(corr, ip, start, every, n=30, asn=14061, version="003.008"):
    for i in range(n):
        t = start + i * every
        corr.observe({"ip": ip, "t": t, "k": "decoy", "a": "vps", "dp": 5900, "sp": 1000 + i,
                      "d": {"module": "vnc"}, "g": {"cc": "US", "asn": asn, "org": "Cloud"},
                      "ci": [["vnc", f"version RFB {version}"]]}, t)


def test_two_vnc_bots_started_120_ms_apart():
    corr = Correlator(10 ** 9)
    _vnc_bot(corr, "159.203.26.125", T + 0.12, 12)
    _vnc_bot(corr, "165.245.192.126", T, 15, version="003.003")
    _vnc_bot(corr, "203.0.113.9", T + 0.5, 12, asn=64500)  # same moment, another network
    corr.observe({"ip": "159.203.1.1", "t": T + 0.2, "k": "syn", "a": "vps", "dp": 22, "sp": 1,
                  "d": {"ttl": 50, "window": 1024}, "g": {"asn": 14061}}, T + 0.2)
    assert [m for _, m in corr.cohorts()] == [["159.203.26.125", "165.245.192.126"]]
    (other,) = corr.profile("165.245.192.126")["started_with"]
    assert (other["ip"], other["gap_s"]) == ("159.203.26.125", 0.12)
    assert other["same"] == ["target", "network", "regular rhythm"]


def test_a_restart_does_not_invent_cohorts():
    # The history starts at the same moment for every busy source; the memory knows better.
    corr = Correlator(10 ** 9)
    _vnc_bot(corr, "159.203.26.125", T, 12)
    _vnc_bot(corr, "165.245.192.126", T + 0.1, 15)
    first = {"159.203.26.125": T - 90_000, "165.245.192.126": T - 50_000}
    corr.first_of, corr.known_since = first.get, lambda: T - 200_000
    assert corr.cohorts() == [] and corr.profile("159.203.26.125")["started_with"] == []
    # Sources already there when the memory began have no known start either.
    first.update({ip: T - 199_990 for ip in first})
    assert corr.cohorts() == []


def test_a_third_bot_four_seconds_later():
    corr = Correlator(10 ** 9)
    n = 7000  # more than a day of it
    _vnc_bot(corr, "165.245.192.126", T, 15, n=n)
    _vnc_bot(corr, "159.203.26.125", T + 0.12, 12, n=n + 1500)
    _vnc_bot(corr, "165.227.204.236", T + 4.2, 13, n=n)
    _vnc_bot(corr, "165.227.1.1", T + 4.5, 13, n=60)  # the same, but gone after minutes
    trio = ["159.203.26.125", "165.227.204.236", "165.245.192.126"]
    assert [m for _, m in corr.cohorts()] == [trio] or trio[1] in corr.cohorts()[0][1]
    others = {o["ip"]: o for o in corr.profile("165.245.192.126")["started_with"]}
    assert "days on end" in others["165.227.204.236"]["same"]
