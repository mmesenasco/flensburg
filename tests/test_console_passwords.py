import asyncio
import hashlib
import json

from aiohttp.test_utils import TestClient, TestServer
from test_console_v2 import ev, make_web, rec

from flensburg.console.correlate import Correlator
from flensburg.console.passwords import PwnedPasswords, analyse, antenna_tokens, shape, targeted


def test_shapes_and_tokens():
    assert shape("") == "empty" and shape("root", "root") == "same as the user name"
    assert shape("123456") == "digits only" and shape("admin") == "lowercase letters"
    assert shape("Admin") == "letters" and shape("abc123") == "letters and digits"
    assert shape("p@ss") == "with symbols"
    tokens = antenna_tokens(["flensburg-racknerd", "vps"], ["96.44.170.36"],
                            ["racknerd-c3c61b8.example.com", "static.host.net"])
    assert "racknerd" in tokens and "flensburg" in tokens and "96.44.170.36" in tokens
    assert "964417036" in tokens and "c3c61b8" in tokens and "vps" not in tokens
    assert "static" not in tokens and "example" in tokens
    assert targeted("Racknerd2026!", tokens) == "racknerd" and targeted("admin", tokens) is None


def test_analyse():
    out = analyse([("root", "root", 3, 5), ("admin", "1234", 2, 2), ("x", None, 1, 1),
                   ("root", "racknerd123", 1, 1)], ["racknerd"])
    assert out["attempts"] == 8 and out["distinct"] == 3
    assert dict(out["shapes"])["same as the user name"] == 5
    assert dict(out["lengths"])["1–4"] == 7
    assert out["targeted"][0]["password"] == "racknerd123"
    assert out["top"][0] == ["root", 3, 5]


class TextResponse:
    def __init__(self, body):
        self.status, self.body = 200, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self):
        return self.body


class RangeSession:
    def __init__(self, body):
        self.body, self.calls = body, []

    def get(self, url, headers=None, **kwargs):
        self.calls.append((url, headers))
        return TextResponse(self.body)


def test_pwned_passwords_k_anonymity():
    digest = hashlib.sha1(b"password", usedforsecurity=False).hexdigest().upper()
    body = f"{digest[5:]}:52256179\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n"
    session = RangeSession(body)
    pp = PwnedPasswords()
    counts = asyncio.run(pp.counts(session, ["password", "password"]))
    assert counts == {"password": 52256179}
    url, headers = session.calls[0]
    assert url.endswith("/range/" + digest[:5]) and headers["Add-Padding"] == "true"
    assert url.count("password") == 1 and len(session.calls) == 1  # only the host name; cached
    other = asyncio.run(pp.counts(RangeSession(""), ["zzz-not-there"]))
    assert other == {"zzz-not-there": 0}
    assert asyncio.run(PwnedPasswords(enabled=False).counts(session, ["x"])) == {"x": None}


def test_targeted_alert_and_endpoint(tmp_path):
    hub, web = make_web(tmp_path, correlator=Correlator(86400))
    hub.correlator = web.correlator
    hub.cred_tokens = ["racknerd"]
    r = rec(1, ip="192.0.2.7", port=23, kind="decoy")
    r["detail"] = {"module": "telnet", "logdata": {"USERNAME": "root",
                                                    "PASSWORD": "Racknerd2026"}}
    hub.publish("vps", r)
    hub.publish("vps", {**r, "seq": 2})
    alerts = [json.loads(a) for a in hub.alerts if '"targeted_password"' in a]
    assert len(alerts) == 1 and "racknerd" in alerts[0]["detail"]
    web.correlator.observe(ev(9, ip="192.0.2.8", k="decoy", cr=[["ssh", "admin", "admin"]]))

    async def main():
        async with TestClient(TestServer(web.app())) as client:
            return await (await client.get("/api/passwords?w=0")).json()

    d = asyncio.run(main())
    assert d["targeted"][0]["password"] == "Racknerd2026"
    assert {row[0] for row in d["top"]} == {"Racknerd2026", "admin"}
    assert all(len(row) == 4 and row[3] is None for row in d["top"])
