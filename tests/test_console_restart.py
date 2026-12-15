"""A restart keeps the per-source hourly state instead of starting from zero."""

import json

from test_console_v2 import make_web, rec


def test_restart_rebuilds_tarpit_and_connections(tmp_path):
    hub, _ = make_web(tmp_path)
    # A source that comes into the tarpit several times, and a plain connection.
    for i in range(1, 5):
        hub.publish("vps", rec(i, kind="tarpit_enter"))
    hub.publish("vps", rec(5, kind="connect"))
    hub.store.flush()
    hub.store.close()

    again, _ = make_web(tmp_path)
    again.restore()
    # The "N times this hour" counter continues from the history, not from zero.
    assert len(again.tarpit_visits.get("198.51.100.7", [])) == 4
    # The connection de-duplication is primed, so an immediate repeat is marked, not counted
    # as a brand-new connection.
    assert ("vps", "198.51.100.7", 40000, 22) in again.connections
    again.publish("vps", rec(5, kind="connect"))
    assert json.loads(again.buffer[-1]).get("rep") == 1


def test_restart_marker_is_a_sensor_record(tmp_path):
    hub, _ = make_web(tmp_path)
    hub.publish("vps", rec(1))
    hub.store.flush()
    hub.store.close()
    again, _ = make_web(tmp_path)
    again.restore()
    markers = [json.loads(line) for line in again.buffer if json.loads(line).get("k") == "sensor"]
    assert len(markers) == 1
    m = markers[0]
    assert m["sys"] == 1 and m["d"]["event"] == "restart" and m["ct"] == "sensor"
    # The marker is replayed as a no-op: a second restart does not pile up state from it.
    again.store.flush()
    again.store.close()
    third, _ = make_web(tmp_path)
    third.restore()
    assert "sensor" not in third.today  # markers are skipped in the category counts
