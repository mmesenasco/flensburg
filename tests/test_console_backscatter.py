"""An ICMP 'spoofed source' from a host that is itself scanning us is our reply being rejected,
not a forged source: no spoofed-source tag, no T1498.001."""

import time

from test_console_v2 import make_web

from flensburg.console import attack
from flensburg.console.correlate import Correlator
from flensburg.console.tags import event_tags


def _icmp(ip, victim):
    return {"schema": "flensburg/1", "seq": 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            "sensor": "s", "kind": "icmp", "src_ip": ip, "proto": "icmp",
            "detail": {"type": 3, "code": 13, "name": "administratively prohibited",
                       "quoted": {"proto": "tcp", "dst": victim, "dst_port": 40000}}}


def test_rejected_reply_is_not_spoofing(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.correlator = Correlator(86400)
    scanner = "203.0.113.50"
    # The host scanned us first: an inbound SYN makes it a known source.
    hub.correlator.observe({"ip": scanner, "t": time.time(), "k": "syn", "a": "vps", "dp": 5899},
                           time.time())
    # Its firewall now rejects our SYN-ACK: an ICMP quoting a packet 'from us to it'.
    event = hub.enrich("vps", _icmp(scanner, scanner))
    assert event["bs"]["type"] == "spoofed" and event["bs"].get("ours") is True
    tags = event_tags(event)
    assert "activity:spoofed-source" not in tags
    assert "activity:reply-rejected" in tags
    assert "T1498.001" not in attack.techniques(tags, "icmp")


def test_real_spoofing_from_unknown_host_still_flagged(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.correlator = Correlator(86400)
    # A third party we never heard from reports a packet forged with our address.
    event = hub.enrich("vps", _icmp("198.18.9.9", "198.18.9.9"))
    assert event["bs"]["type"] == "spoofed" and not event["bs"].get("ours")
    tags = event_tags(event)
    assert "activity:spoofed-source" in tags
    assert "T1498.001" in attack.techniques(tags, "icmp")
