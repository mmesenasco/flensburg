"""Canonical scanner name, the declared-scanner-vs-DROP conflict, and the full-scan event."""

import json
from types import SimpleNamespace

from test_console_v2 import make_web

from flensburg.console.correlate import Correlator
from flensburg.console.scanners import canonical_org

T = 1_800_000_000.0


def test_rethem_and_internettl_are_one_name():
    assert canonical_org("Rethem") == "internettl"
    assert canonical_org("internettl") == "internettl"


def test_declared_scanner_in_drop_is_flagged_as_conflict():
    corr = Correlator(10 ** 9)
    corr.observe({"ip": "192.0.2.5", "t": T, "k": "syn", "a": "vps", "dp": 80,
                  "i": ["spamhaus-drop"], "rs": "internettl"}, T)
    prof = corr.profile("192.0.2.5")
    assert prof["conflict"] == "research-vs-drop"
    # A plain declared scanner, not in DROP, has no conflict.
    corr.observe({"ip": "192.0.2.6", "t": T, "k": "syn", "a": "vps", "dp": 80,
                  "rs": "censys"}, T)
    assert corr.profile("192.0.2.6")["conflict"] is None


def test_full_scan_emits_a_dedicated_event(tmp_path):
    hub, _ = make_web(tmp_path)
    src = SimpleNamespace(ports={i: 1 for i in range(600)}, ports_other=0,
                          first=T, last=T + 300, n=6000, sequence=[1, 2, 3])
    hub._maybe_scan_event("203.0.113.9", src)
    marker = json.loads(hub.buffer[-1])
    assert marker["k"] == "sensor" and marker["d"]["event"] == "scan"
    assert marker["ip"] == "203.0.113.9" and marker["d"]["ports"] == 600
    assert "wide scan in progress" in marker["x"] and "(0.9% of all)" in marker["x"]
    assert marker["t"] == T + 300 and marker["d"]["ports_per_hour"] == 7200
    # A second crossing within the cooldown does not announce again.
    before = len(hub.buffer)
    hub._maybe_scan_event("203.0.113.9", src)
    assert len(hub.buffer) == before


def test_narrow_source_is_not_a_full_scan(tmp_path):
    hub, _ = make_web(tmp_path)
    src = SimpleNamespace(ports={i: 1 for i in range(50)}, ports_other=0,
                          first=T, last=T + 300, n=50, sequence=[])
    before = len(hub.buffer)
    hub._maybe_scan_event("203.0.113.10", src)
    assert len(hub.buffer) == before  # below the threshold: no event
