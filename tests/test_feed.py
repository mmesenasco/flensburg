import asyncio
import json
import shutil
import ssl
import subprocess
import urllib.request

import pytest
from aiohttp.test_utils import TestClient, TestServer

from flensburg.archive import Archive
from flensburg.config import FeedConfig
from flensburg.feed import Feed, FeedError, RateLimiter, build_ssl_context, load_tokens
from flensburg.pipeline import Pipeline
from flensburg.records import Record

TOKEN = "t" * 40


def feed_cfg(**overrides):
    data = {"port": 8843, "tls_cert": "/c", "tls_key": "/k", "client_ca": "/ca"}
    data.update(overrides)
    return FeedConfig.model_validate(data)


def make_feed(tmp_path, records=30, tokens=None, **cfg):
    archive = Archive(tmp_path / "archive", 7, 2**30)
    for seq in range(1, records + 1):
        archive.write(Record(kind="syn", src_ip="198.51.100.7", proto="tcp", sensor="t",
                             seq=seq, dst_port=22).to_json())
    archive.flush()
    pipeline = Pipeline("t", 1000, [archive])
    return Feed(feed_cfg(**cfg), archive, pipeline, tokens)


def call(feed, method, path, headers=None):
    async def scenario():
        async with TestClient(TestServer(feed.app())) as client:
            resp = await client.request(method, path, headers=headers or {})
            return resp.status, dict(resp.headers), await resp.read()
    return asyncio.run(scenario())


def test_records_with_cursor(tmp_path):
    feed = make_feed(tmp_path)
    status, headers, body = call(feed, "GET", "/v1/records?after=10&limit=5")
    assert status == 200
    lines = [json.loads(x) for x in body.splitlines()]
    assert [r["seq"] for r in lines] == [11, 12, 13, 14, 15]
    assert headers["X-Flensburg-Next-After"] == "15"
    assert headers["X-Flensburg-Gap"] == "false"
    assert headers["X-Flensburg-Last-Seq"] == "30"
    assert headers["Server"] == "flensburg"
    assert headers["Content-Type"].startswith("application/x-ndjson")


def test_nothing_new_keeps_cursor(tmp_path):
    status, headers, body = call(make_feed(tmp_path), "GET", "/v1/records?after=30")
    assert status == 200 and body == b"" and headers["X-Flensburg-Next-After"] == "30"


@pytest.mark.parametrize("query", ["?foo=1", "?after=-1", "?after=abc", "?limit=0",
                                   "?limit=999999", "?after=1&after=2", "?after=" + "9" * 30])
def test_bad_queries(tmp_path, query):
    status, _, body = call(make_feed(tmp_path), "GET", "/v1/records" + query)
    assert status == 400
    assert "error" in json.loads(body)


def test_status(tmp_path):
    status, _, body = call(make_feed(tmp_path), "GET", "/v1/status")
    data = json.loads(body)
    assert status == 200
    assert data["schema"] == "flensburg/1"
    assert data["archive"]["first_seq"] == 1 and data["archive"]["last_seq"] == 30


def test_unknown_path_and_method(tmp_path):
    feed = make_feed(tmp_path)
    assert call(feed, "GET", "/v1/nope")[0] == 404
    assert call(feed, "POST", "/v1/records")[0] == 405
    assert call(feed, "HEAD", "/v1/records")[0] == 405


def test_tokens(tmp_path):
    feed = make_feed(tmp_path, tokens=[TOKEN.encode()])
    assert call(feed, "GET", "/v1/status")[0] == 401
    assert call(feed, "GET", "/v1/status", {"Authorization": "Bearer wrong"})[0] == 401
    assert call(feed, "GET", "/v1/status", {"Authorization": f"Bearer {TOKEN}"})[0] == 200


def test_allow_from(tmp_path):
    denied = make_feed(tmp_path, allow_from=["192.0.2.0/24"])
    assert call(denied, "GET", "/v1/status")[0] == 403
    allowed = make_feed(tmp_path / "b", allow_from=["127.0.0.0/8", "::1/128"])
    assert call(allowed, "GET", "/v1/status")[0] == 200


def test_rate_limiter():
    limiter = RateLimiter(per_minute=60)
    results = [limiter.allow("a", now=100.0) for _ in range(20)]
    assert results.count(True) == 10  # burst
    assert limiter.allow("a", now=101.5)  # refilled about 1.5 tokens
    assert limiter.allow("b", now=100.0)  # other clients are independent


def test_load_tokens(tmp_path):
    path = tmp_path / "tokens"
    path.write_text(f"# comment\n\n{TOKEN}\n")
    assert load_tokens(path) == [TOKEN.encode()]
    path.write_text("short\n")
    with pytest.raises(FeedError, match="at least"):
        load_tokens(path)
    path.write_text("# only a comment\n")
    with pytest.raises(FeedError, match="no token"):
        load_tokens(path)


# -- mutual TLS end to end ------------------------------------------------------------------

def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def pki(tmp_path):
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
    d = tmp_path / "pki"
    d.mkdir()
    for name in ("ca", "badca"):
        _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-nodes", "-days", "2", "-subj", f"/CN={name}", "-keyout", f"{name}.key",
                 "-out", f"{name}.crt", "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    # Python 3.13 verifies strictly: leaf certificates need these extensions too.
    common = ("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
              "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    (d / "server.ext").write_text(common + "extendedKeyUsage=serverAuth\n"
                                  "subjectAltName=IP:127.0.0.1\n")
    (d / "client.ext").write_text(common + "extendedKeyUsage=clientAuth\n")
    for name, ca in (("server", "ca"), ("client", "ca"), ("intruder", "badca")):
        _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=d)
        extra = ["-extfile", "server.ext" if name == "server" else "client.ext"]
        _openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
                 "-CAcreateserial", "-days", "2", "-out", f"{name}.crt", *extra, cwd=d)
    return d


def test_mutual_tls(tmp_path, pki):
    feed = make_feed(tmp_path, host="127.0.0.1",
                     tls_cert=str(pki / "server.crt"), tls_key=str(pki / "server.key"),
                     client_ca=str(pki / "ca.crt"))
    server_ctx = build_ssl_context(feed.cfg)

    def fetch(port, cert):
        ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        if cert:
            ctx.load_cert_chain(str(pki / f"{cert}.crt"), str(pki / f"{cert}.key"))
        with urllib.request.urlopen(f"https://127.0.0.1:{port}/v1/status", context=ctx,
                                    timeout=5) as resp:
            return resp.status

    async def scenario():
        server = TestServer(feed.app(), host="127.0.0.1")
        await server.start_server(ssl=server_ctx)
        try:
            ok = await asyncio.to_thread(fetch, server.port, "client")
            failures = []
            for cert in (None, "intruder"):
                try:
                    await asyncio.to_thread(fetch, server.port, cert)
                    failures.append(f"{cert} accepted")
                except (ssl.SSLError, OSError):
                    pass
            return ok, failures
        finally:
            await server.close()

    ok, failures = asyncio.run(scenario())
    assert ok == 200
    assert not failures
