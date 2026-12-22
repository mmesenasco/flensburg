"""Labels, counters and patterns that say what they mean."""

from test_console_repeats import IP, console, one_hour, vnc

from flensburg.console.attack import techniques
from flensburg.console.correlate import MAX_SIGS, Correlator, cred_label

T = 1_800_000_000.0


def test_a_password_alone_has_no_missing_user():
    assert cred_label(None, "1234") == "password: 1234"
    assert cred_label(None, "") == "password: (empty)"
    assert cred_label(None, "1234", "vnc") == "VNC password: 1234"
    assert cred_label("root", None) == "root / (not recorded)"
    assert cred_label("", "x") == "(empty) / x"  # the client did send an empty name


def test_password_guessing_is_not_vulnerability_scanning():
    assert techniques(["activity:decoy", "activity:login"]) == ["T1110.001"]
    assert techniques(["activity:decoy"]) == ["T1595.002"]
    assert "T1595.002" in techniques(["activity:decoy", "activity:login", "probe:dns-x"])


def test_services_count_connections_also_after_a_restart(tmp_path, monkeypatch):
    one_hour(monkeypatch)
    hub = console(tmp_path)
    for i in range(1, 11):
        for _ in range(2):  # two records for each connection
            r = vnc(i, f"{i:032x}")
            hub.publish("vps", r)
    before = hub.correlator.profile(IP)
    assert before["n"] == 20
    assert before["connections"] == 10 and before["services"] == {"vnc": 10}
    hub.store.flush()
    hub.store.close()
    again = console(tmp_path)
    again.restore()
    after = again.correlator.profile(IP)
    assert (after["n"], after["connections"], after["services"]) == (20, 10, {"vnc": 10})


def test_a_wordlist_does_not_hide_the_client():
    corr = Correlator(10 ** 9)
    for i in range(100):
        corr.observe({"ip": IP, "t": T + i, "k": "decoy", "a": "vps", "dp": 5900, "sp": i,
                      "d": {"module": "vnc"}, "cr": [["vnc", None, f"pw{i}"]]}, T + i)
    corr.observe({"ip": IP, "t": T + 200, "k": "decoy", "a": "vps", "dp": 5900, "sp": 200,
                  "d": {"module": "vnc"}, "ci": [["vnc", "version RFB 003.003"]]}, T + 200)
    patterns = corr.profile(IP)["patterns"]
    assert sum(p["kind"] == "cred" for p in patterns) <= MAX_SIGS
    assert [p["n"] for p in patterns if "003.003" in p["label"]] == [1]
