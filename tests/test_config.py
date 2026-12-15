from pathlib import Path

import pytest

from flensburg.cli import main
from flensburg.config import Config, ConfigError, HandlerKind, load_config, parse_port_spec

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "flensburg.yaml"

FEED_OK = {
    "port": 8843,
    "tls_cert": "/c.crt",
    "tls_key": "/c.key",
    "client_ca": "/ca.crt",
}


def cfg(**overrides):
    data = {"ports": {"exclude": [8843]}, "feed": dict(FEED_OK)}
    data.update(overrides)
    return Config.model_validate(data)


def test_example_is_valid():
    c = load_config(EXAMPLE)
    assert c.archive.retention_days == 7
    assert c.tarpit.max_connections == 512
    assert c.ports.handler_for(22).handler is HandlerKind.TARPIT
    assert c.ports.handler_for(23).handler is HandlerKind.SHELL
    assert c.ports.handler_for(445).handler is HandlerKind.LISTENER
    assert c.ports.handler_for(31337) is None
    assert c.listener.capture_credentials is False


def test_cli_check_config(capsys):
    assert main(["check-config", str(EXAMPLE)]) == 0
    out = capsys.readouterr().out
    assert "configuration OK" in out
    assert "tarpit/ssh" in out
    assert "passwords   redacted" in out


def test_cli_reports_invalid(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "ports: {exclude: [8843], rules: [{ports: [22], handler: tarpit}]}\n"
        "feed: {port: 8843, tls_cert: /c, tls_key: /k, client_ca: /ca}\n"
    )
    assert main(["check-config", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "ports.rules.0: ports 22: a tarpit needs a style" in err
    assert "pydantic" not in err


def test_feed_section_required(tmp_path):
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    with pytest.raises(ConfigError, match="'feed' section is required"):
        load_config(empty)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [(22, [22]), ("8000-8002", [8000, 8001, 8002]), ([25, "20-21"], [20, 21, 25])],
)
def test_port_spec(spec, expected):
    assert parse_port_spec(spec) == expected


@pytest.mark.parametrize("spec", [0, 65536, "x", "10-5", True, "1-70000", None])
def test_port_spec_rejects(spec):
    with pytest.raises(ValueError):
        parse_port_spec(spec)


def test_two_handlers_on_one_port():
    rules = [
        {"ports": [22], "handler": "tarpit", "style": "ssh"},
        {"ports": [20, 22], "handler": "listener"},
    ]
    with pytest.raises(ValueError, match="port 22 has two handlers"):
        cfg(ports={"exclude": [8843], "rules": rules})


def test_excluded_port_cannot_be_handled():
    rules = [{"ports": [443], "handler": "listener"}]
    with pytest.raises(ValueError, match="port 443 is excluded"):
        cfg(ports={"exclude": [443, 8843], "rules": rules})


def test_options_must_match_handler():
    with pytest.raises(ValueError, match="only applies to the tarpit"):
        cfg(ports={"exclude": [8843],
                   "rules": [{"ports": [1], "handler": "listener", "style": "ssh"}]})
    with pytest.raises(ValueError, match="only applies to the opencanary"):
        cfg(ports={"exclude": [8843],
                   "rules": [{"ports": [1], "handler": "listener", "module": "ftp"}]})


@pytest.mark.parametrize("module", ["ntp", "snmp", "tftp", "portscan", "nope"])
def test_opencanary_rejects_udp_and_portscan_modules(module):
    with pytest.raises(ValueError, match="disallowed module"):
        cfg(opencanary={"enabled": True},
            ports={"exclude": [8843],
                   "rules": [{"ports": [21], "handler": "opencanary", "module": module}]})


def test_opencanary_rules_need_opencanary_enabled():
    with pytest.raises(ValueError, match="opencanary.enabled is false"):
        cfg(ports={"exclude": [8843],
                   "rules": [{"ports": [21], "handler": "opencanary", "module": "ftp"}]})


def test_unknown_keys_rejected():
    with pytest.raises(ValueError):
        cfg(tarpitt={"max_connections": 1})


def test_feed_requires_tls_and_auth():
    with pytest.raises(ValueError, match="TLS is required"):
        cfg(feed={"port": 8843})
    with pytest.raises(ValueError, match="client_ca"):
        cfg(feed={"port": 8843, "tls_cert": "/c", "tls_key": "/k"})
    with pytest.raises(ValueError, match="allow_from"):
        cfg(feed={"port": 8843, "tls_cert": "/c", "tls_key": "/k", "tokens_file": "/t"})
    ok = cfg(feed={"port": 8843, "tls_cert": "/c", "tls_key": "/k", "tokens_file": "/t",
                   "allow_from": ["192.0.2.0/24"]})
    assert ok.feed.allow_from == ["192.0.2.0/24"]


def test_feed_port_must_be_excluded():
    with pytest.raises(ValueError, match="add port 8843 to ports.exclude"):
        cfg(ports={"exclude": []})


def test_something_must_leave_the_sensor():
    with pytest.raises(ValueError, match="nothing leaves the sensor"):
        Config.model_validate({"feed": {"enabled": False}})


def test_push_requires_https():
    with pytest.raises(ValueError, match="https"):
        cfg(push={"enabled": True, "url": "http://example.org/in"})


def test_tarpit_limits_are_bounded():
    with pytest.raises(ValueError):
        cfg(tarpit={"max_connections": 0})
    with pytest.raises(ValueError):
        cfg(tarpit={"max_per_source": 1000})


def test_load_config_errors(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.yaml")
    not_mapping = tmp_path / "list.yaml"
    not_mapping.write_text("- 1\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(not_mapping)


def test_vps_example_is_valid():
    c = load_config(EXAMPLE.with_name("flensburg-vps.yaml"))
    assert 52022 in c.ports.exclude and c.ports.handler_for(22).style.value == "ssh"
    assert not c.debug_output.enabled and c.feed.client_ca is not None


def test_run_reports_missing_certificates(tmp_path, capsys):
    path = tmp_path / "c.yaml"
    path.write_text("ports: {exclude: [8843]}\n"
                    f"archive: {{path: {tmp_path / 'archive'}}}\n"
                    "feed: {port: 8843, tls_cert: /nonexistent/c, tls_key: /nonexistent/k,"
                    " client_ca: /nonexistent/ca}\n")
    assert main(["run", str(path)]) == 1
    assert "feed certificates" in capsys.readouterr().err


def test_cli_check_config_names_who_keeps_passwords(tmp_path, capsys):
    text = EXAMPLE.read_text().replace("shell:\n", "shell:\n  capture_credentials: true\n", 1)
    if "shell:\n  capture_credentials: true" not in text:
        text += "\nshell:\n  capture_credentials: true\n"
    path = tmp_path / "f.yaml"
    path.write_text(text)
    assert main(["check-config", str(path)]) == 0
    assert "passwords   kept by shell" in capsys.readouterr().out
