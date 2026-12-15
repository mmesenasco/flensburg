"""Field-consistency round: verdicts, decoy mapping, scanner scoring, registry check."""

from flensburg.console import attack
from flensburg.console.actors import score_parts
from flensburg.console.correlate import Correlator, port_bands
from flensburg.console.registry import registry_of, rir_mismatch
from flensburg.console.tags import drop_generic_actor, event_tags, verdict

T = 1_800_000_000.0


def test_listed_source_is_suspicious_not_unknown():
    assert verdict([], listed=False) == "unknown"
    assert verdict([], listed=True) == "suspicious"  # on an IoC feed, nothing aggressive seen
    assert verdict(["exploit:x"], listed=True) == "malicious"  # aggression still wins
    assert verdict(["actor:censys"], listed=True) == "benign"  # a declared scanner stays benign


def test_decoy_events_get_a_tag_and_a_technique():
    tags = event_tags({"k": "decoy", "d": {"module": "rdp"}})
    assert "activity:decoy" in tags
    assert "T1595.002" in attack.techniques(["activity:decoy"], "decoy")


def test_declared_scanner_gets_no_ioc_points():
    corr = Correlator(10 ** 9)
    base = {"a": "vps", "t": T, "g": {"cc": "US", "asn": 1}, "i": ["ipsum"]}
    corr.observe({**base, "ip": "192.0.2.1", "k": "syn", "dp": 80}, T)
    corr.observe({**base, "ip": "198.51.100.9", "k": "syn", "dp": 80, "rs": "censys",
                  "tg": ["actor:censys"]}, T)
    plain = score_parts(corr.sources["192.0.2.1"])
    scanner = score_parts(corr.sources["198.51.100.9"])
    assert plain.get("IoC lists") == 2
    assert "IoC lists" not in scanner  # a declared scanner is not scored for being listed


def test_generic_actor_tag_dropped_when_named():
    assert drop_generic_actor(["actor:modat", "actor:scanners", "probe:x"]) == [
        "actor:modat", "probe:x"]
    # With no named scanner, the generic one stays.
    assert drop_generic_actor(["actor:scanners", "probe:x"]) == ["actor:scanners", "probe:x"]


def test_port_bands_counts_distinct_by_range():
    from collections import Counter
    ports = Counter({22: 1, 80: 1, 8080: 1, 50000: 1})
    b = port_bands(ports, other=3)
    assert b["distinct"] == 7 and b["system"] == 2 and b["registered"] == 1
    assert b["dynamic"] == 1 + 3 and b["untracked"] == 3


def test_pattern_hits_counted_per_source():
    corr = Correlator(10 ** 9)
    for i in range(4):
        corr.observe({"ip": "203.0.113.9", "t": T + i, "k": "payload", "a": "vps", "dp": 80,
                      "d": {}, "ix": {"hosts": ["evil.example"]}}, T + i)
    prof = corr.profile("203.0.113.9")
    host = [p for p in prof["patterns"] if p["kind"] == "host"]
    assert host and host[0]["n"] == 4


def test_registry_mismatch_flags_lacnic_in_us_only():
    assert registry_of("201.79.17.187") == "LACNIC"
    assert registry_of("8.8.8.8") is None
    assert registry_of("2001:db8::1") is None
    assert rir_mismatch("201.79.17.187", "US")  # LACNIC space, US geo -> note
    assert rir_mismatch("201.79.17.187", "BR") is None  # consistent, no note
    assert rir_mismatch("8.8.8.8", "US") is None  # not single-registry space
