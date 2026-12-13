import json
import os
from pathlib import Path

from flensburg.config import Config
from flensburg.opencanary import LogFollower, build_config, module_of, to_record
from flensburg.pipeline import Pipeline

# Real log written by OpenCanary 0.9.10 with a configuration from build_config: FTP, Redis, HTTP
# and telnet logins on loopback.
SAMPLE = Path(__file__).parent / "data" / "opencanary-0.9.10.log"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "flensburg.yaml"


def drain(pipeline):
    out = []
    while not pipeline.queue.empty():
        out.append(pipeline.queue.get_nowait().to_dict())
    return out


def follower(tmp_path, log, capture=False):
    pipeline = Pipeline("t", 1000, [])
    return LogFollower(log, tmp_path / "state.json", pipeline, capture, 3600), pipeline


def test_build_config_matches_rules():
    cfg = Config.model_validate(
        __import__("yaml").safe_load(EXAMPLE.read_text()))
    conf = build_config(cfg)
    enabled = {k[:-8]: conf.get(k[:-8] + ".port") for k, v in conf.items()
               if k.endswith(".enabled") and v}
    assert enabled == {"ftp": 21, "telnet": 23, "mssql": 1433, "mysql": 3306, "rdp": 3389,
                       "vnc": 5900, "redis": 6379, "http": 8080}
    for off in ("portscan", "snmp", "ntp", "tftp", "sip", "smb", "ssh"):
        assert conf[f"{off}.enabled"] is False
    handler = conf["logger"]["kwargs"]["handlers"]["file"]
    assert handler["class"] == "logging.handlers.RotatingFileHandler"
    assert handler["backupCount"] == 1
    assert set(conf["logger"]["kwargs"]["handlers"]) == {"file"}  # nothing over the network


def test_module_of():
    assert module_of(2000) == "ftp" and module_of(17001) == "redis"
    assert module_of(9003) == "mysql" and module_of(42001) == "unknown"


def test_real_log_redacted_by_default(tmp_path):
    f, pipeline = follower(tmp_path, SAMPLE)
    assert f.poll() == 10
    records = drain(pipeline)
    assert pipeline.counters["opencanary_system_messages"] == 5
    assert [r["detail"]["module"] for r in records] == ["ftp", "redis", "redis", "http", "telnet"]
    ftp, auth, info, http, telnet = records
    assert ftp["kind"] == "decoy" and ftp["dst_port"] == 12121 and ftp["src_ip"] == "127.0.0.1"
    assert ftp["detail"]["logdata"] == {"PASSWORD": "[redacted]", "USERNAME": "[redacted]"}
    assert auth["detail"]["logdata"]["ARGS"] == "[redacted]"
    assert info["detail"]["logdata"]["CMD"] == "INFO" and "redacted" not in info["detail"]
    assert http["detail"]["logdata"]["PATH"] == "/index.html"
    assert http["detail"]["logdata"]["USERAGENT"].startswith("Python-urllib")
    assert telnet["detail"]["redacted"] is True
    blob = json.dumps(records)
    assert "hunter2" not in blob and "sekret" not in blob and "toor" not in blob


def test_real_log_with_credentials(tmp_path):
    f, pipeline = follower(tmp_path, SAMPLE, capture=True)
    f.poll()
    blob = json.dumps(drain(pipeline))
    assert "hunter2" in blob and "sekret" in blob


def test_follow_append_restart_and_rotation(tmp_path):
    log = tmp_path / "opencanary.log"
    lines = SAMPLE.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:7]))
    f, pipeline = follower(tmp_path, log)
    f.poll()
    assert len(drain(pipeline)) == 2

    with log.open("ab") as fh:  # a partial line is left for later
        fh.write(lines[7] + lines[8][:20])
    f.poll()
    assert len(drain(pipeline)) == 1

    # A restart resumes from the saved position: nothing is repeated.
    f2, pipeline2 = follower(tmp_path, log)
    with log.open("ab") as fh:
        fh.write(lines[8][20:])
    f2.poll()
    assert [r["detail"]["module"] for r in drain(pipeline2)] == ["http"]

    # Rotation: the file is renamed and a new one starts.
    os.replace(log, tmp_path / "opencanary.log.1")
    log.write_bytes(lines[9])
    f2.poll()
    assert [r["detail"]["module"] for r in drain(pipeline2)] == ["telnet"]


def test_hostile_lines(tmp_path):
    log = tmp_path / "opencanary.log"
    evil = {"logtype": 3000, "src_host": "198.51.100.7", "src_port": 4444, "dst_port": 99999,
            "logdata": {"PATH": "/" + "A" * 5000 + "\x1b[31m", "x" * 300: list(range(100))}}
    log.write_bytes(b"not json\n[1,2]\n" + json.dumps(evil).encode() + b"\n"
                    + b"{" + b"x" * 70000 + b"}\n")
    f, pipeline = follower(tmp_path, log)
    f.poll()
    records = drain(pipeline)
    assert pipeline.counters["opencanary_malformed"] == 2
    assert pipeline.counters["opencanary_lines_too_long"] == 1
    assert len(records) == 1
    rec = records[0]
    assert "dst_port" not in rec  # out of range is dropped
    path = rec["detail"]["logdata"]["PATH"]
    assert len(path) <= 256 and "\x1b" not in path
    assert all(len(k) <= 64 for k in rec["detail"]["logdata"])


def test_system_messages_and_missing_source_are_skipped():
    pipeline = Pipeline("t", 10, [])
    assert to_record({"logtype": 1001, "src_host": ""}, pipeline, False) is None
    assert to_record({"logtype": 2000, "src_host": ""}, pipeline, False) is None


def test_missing_log_is_not_an_error(tmp_path):
    f, _ = follower(tmp_path, tmp_path / "absent.log")
    assert f.poll() == 0 and f.stale
