"""Long-term aggregated trends: per-record accumulation, daily rollup, retention, time series."""

import tempfile
import time
from pathlib import Path

from flensburg.console.config import MemoryConfig
from flensburg.console.memory import DAY, LongMemory, day_of


def _mem(**cfg):
    return LongMemory(MemoryConfig(**cfg), Path(tempfile.mkdtemp()))


def _rec(ip, t, cat, iv, cc, asn, tags=(), listed=()):
    return {"ip": ip, "t": t, "k": "syn", "a": "vps", "dp": 23, "ct": cat, "iv": iv,
            "g": {"cc": cc, "asn": asn}, "tg": list(tags), "i": list(listed)}


def _feed_day(m, d, n, **kw):
    base = d * DAY + 3600
    for i in range(n):
        m.observe(_rec(f"{kw.get('ipbase', '1.2.3')}.{i % 5}", base + i * 60, **{
            k: v for k, v in kw.items() if k != "ipbase"}), [])


def test_rollup_and_timeline():
    m = _mem()
    today = day_of(time.time())
    _feed_day(m, today - 2, 30, cat="scan", iv=0, cc="US", asn=15169)
    _feed_day(m, today - 1, 12, cat="exploit", iv=3, cc="CN", asn=4134,
              tags=["exploit:x"], listed=["ipsum"], ipbase="9.9.9")
    m.flush()
    assert m.roll_days() == 2  # both completed days rolled
    ts = m.trend_series((today - 3) * DAY, time.time(), "day")
    recs = ts["records"]
    assert recs["cat:scan"][ts["buckets"].index((today - 2) * DAY)] == 30
    assert recs["cat:exploit"][ts["buckets"].index((today - 1) * DAY)] == 12
    assert recs["v:malicious"][ts["buckets"].index((today - 1) * DAY)] == 12
    assert recs["lvl:3"][ts["buckets"].index((today - 1) * DAY)] == 12
    # Unique sources (daily union) for the total and per country.
    assert ts["sources"]["*"][ts["buckets"].index((today - 2) * DAY)] == 5
    assert ts["sources"]["cc:US"][ts["buckets"].index((today - 2) * DAY)] == 5


def test_today_is_aggregated_on_the_fly():
    m = _mem()
    today = day_of(time.time())
    _feed_day(m, today, 8, cat="probe", iv=1, cc="DE", asn=3320)
    m.flush()
    ts = m.trend_series(today * DAY, time.time(), "day")
    # today is not rolled yet, but the series still includes it from the hourly counts
    assert ts["records"]["cat:probe"][-1] == 8


def test_trend_rows_outlive_the_per_source_rows():
    # day_counts and tag_days are kept for trend_days; source_days only for days.
    m = _mem(days=3, trend_days=400, hour_days=3)
    now = time.time()
    old = day_of(now) - 10  # older than days(3), younger than trend_days(400)
    _feed_day(m, old, 20, cat="scan", iv=0, cc="US", asn=15169)
    m.flush()
    m.roll_days(now)
    m.enforce_retention(now)
    # the heavy per-source rows for that day are gone...
    assert m.db.execute("SELECT count(*) FROM source_days WHERE day = ?", (old,)).fetchone()[0] == 0
    # ...but the compact daily counts remain for the long term
    assert m.db.execute("SELECT count(*) FROM day_counts WHERE day = ?", (old,)).fetchone()[0] > 0


def test_top_countries_are_capped_per_day():
    m = _mem()
    today = day_of(time.time())
    base = (today - 1) * DAY + 3600
    for i in range(60):  # 60 distinct countries in one day
        m.observe(_rec(f"5.5.{i}.1", base + i, "scan", 0, f"C{i:02d}", 1000 + i), [])
    m.flush()
    m.roll_days()
    ccs = m.db.execute("SELECT count(*) FROM day_counts WHERE day = ? AND key LIKE 'cc:%'",
                       (today - 1,)).fetchone()[0]
    assert ccs == 20  # only the top 20 countries are kept long-term


def test_only_known_service_ports_are_counted():
    m = _mem()
    today = day_of(time.time())
    for i, port in enumerate((23, 23, 5900, *range(40000, 40100))):
        r = _rec(f"1.2.3.{i}", today * DAY + 60, "scan", 0, "US", 1)
        m.observe({**r, "dp": port}, [])
    m.observe({**_rec("1.2.3.4", today * DAY + 60, "probe", 0, "US", 1), "dp": None}, [])
    m.flush()
    recs = m.trend_series(today * DAY, today * DAY + 60, "day")["records"]
    assert {k: v[-1] for k, v in recs.items() if k.startswith("dp:")} == {"dp:23": 2, "dp:5900": 1}
