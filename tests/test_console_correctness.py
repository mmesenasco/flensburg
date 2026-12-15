import json

from test_console_v2 import make_web, rec

from flensburg.console.asn import AsnFallback
from flensburg.console.filters import Filters
from flensburg.console.intel import client_identity, credentials, decoy_probe, misdirected
from flensburg.protocols import printable


def decoy(module, **logdata):
    # The antenna writes decoy fields with non-printable bytes as \xNN.
    return {"handler": "opencanary", "module": module,
            "logdata": {k: printable(str(v).encode("utf-8"), 200) for k, v in logdata.items()}}


def test_telnet_negotiation_is_not_part_of_the_user_name():
    for raw in ("\xfe\x01root", "\xff\xfd\x01\xff\xfb\x03root", "root"):
        assert credentials("decoy", decoy("telnet", USERNAME=raw, PASSWORD="xc3511")) == [
            ["telnet", "root", "xc3511"]]


def test_probes_are_not_logins():
    cases = {"GET / HTTP/1.0": "wrong-port-http", "\x16\x03\x01\x02\x00": "wrong-port-tls",
             "\x80\x00\x00(\x12\x34": "wrong-port-rpc", "\x05\x01\x00": "open-proxy",
             "DmdT\x00\x00\x00": "dmdt", "Hello, world": "hello-world",
             "SSH-2.0-Go": "wrong-port-ssh"}
    for raw, probe in cases.items():
        d = decoy("telnet", USERNAME=raw, PASSWORD="x")
        assert credentials("decoy", d) == [], raw
        assert decoy_probe(d) == probe, raw
    assert misdirected("admin") is None and misdirected("\x01\x02\x03\x04") == "binary-probe"


def test_rdp_cookie_is_the_client_not_a_login():
    d = decoy("rdp", USERNAME="Administr", RDP_PROTOCOLS="TLS+CredSSP")
    assert credentials("decoy", d) == []
    assert client_identity("decoy", d) == [["rdp", "cookie Administr"],
                                           ["rdp", "requests TLS+CredSSP"]]


def test_mssql_fields_and_missing_values():
    d = decoy("mssql", UserName="sa", Password="123456", AppName="sqlcmd",
              CltIntName="ODBC", HostName="WIN-1")
    assert credentials("decoy", d) == [["mssql", "sa", "123456"]]
    assert client_identity("decoy", d) == [["mssql", "library ODBC · app sqlcmd · host WIN-1"]]
    assert credentials("decoy", decoy("mssql", USERNAME="", PASSWORD="")) == []
    assert credentials("decoy", decoy("ftp", USERNAME="anonymous", PASSWORD="")) == [
        ["ftp", "anonymous", ""]]


def test_hub_marks_repeats_probes_and_clients(tmp_path):
    hub, _ = make_web(tmp_path)
    for i, user in enumerate(("root", "admin")):
        r = rec(10 + i, ip="192.0.2.8", port=2121, kind="decoy")
        r["src_port"] = 40000
        r["detail"] = decoy("ftp", USERNAME=user, PASSWORD="x")
        hub.publish("vps", r)
    first, second = (json.loads(x) for x in list(hub.buffer)[-2:])
    assert "rep" not in first and second["rep"] == 1
    r = rec(20, ip="192.0.2.9", port=23, kind="decoy")
    r["detail"] = decoy("telnet", USERNAME="GET / HTTP/1.1", PASSWORD="")
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["ex"] == ["wrong-port-http"] and "cr" not in e
    assert "probe:wrong-port-http" in e["tg"]
    r = rec(21, ip="192.0.2.10", port=3389, kind="decoy")
    r["detail"] = decoy("rdp", USERNAME="hello")
    hub.publish("vps", r)
    e = json.loads(hub.buffer[-1])
    assert e["ci"] == [["rdp", "cookie hello"]] and "cr" not in e
    profile = hub.correlator.profile("192.0.2.8") if hub.correlator else None
    if profile is not None:
        assert profile["connections"] == 1
    f = Filters.from_query({"conn": "1", "w": "0"})
    kept = [x["seq"] for x in f.select([list(hub.buffer)])]
    assert 11 not in kept and 10 in kept


def test_asn_fallback(tmp_path):
    a = AsnFallback(tmp_path)
    a.parse(["16777216\t16777471\t13335\tUS\tCLOUDFLARENET\n",
             "16777472\t16778239\t0\tNone\tNot routed\n",
             "3221225984\t3221226239\t64500\tZZ\tEXAMPLE-NET\n"])
    assert a.get("1.0.0.7") == (13335, "CLOUDFLARENET")
    assert a.get("1.0.1.1") is None and a.get("192.0.2.200") == (64500, "EXAMPLE-NET")
    assert a.get("2001:db8::1") is None and a.get("not an ip") is None
