"""Console configuration (one YAML file, unknown keys rejected)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ..config import ConfigError, format_errors


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class AntennaSource(_Strict):
    """One antenna feed. The console always connects out; nothing connects to it."""

    name: str
    url: str  # base URL of the feed, e.g. https://203.0.113.10:8843
    ca_file: Path  # CA that signed the antenna feed certificate
    client_cert: Path | None = None  # for mutual TLS
    client_key: Path | None = None
    token_file: Path | None = None  # for token access
    records: Literal["all", "summary"] = "all"
    # Where the antenna is, to draw where the traffic goes. Optional.
    lat: float | None = Field(None, ge=-90, le=90)
    lon: float | None = Field(None, ge=-180, le=180)
    # Resume from this many records back when the console starts (0: live only).
    backlog: int = Field(2000, ge=0, le=100_000)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not NAME.match(value):
            raise ValueError("use letters, digits, '.', '_' or '-' (at most 64)")
        return value

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("the antenna feed is only reachable over https://")
        return value.rstrip("/")

    @model_validator(mode="after")
    def _auth(self) -> AntennaSource:
        if (self.client_cert is None) != (self.client_key is None):
            raise ValueError("client_cert and client_key go together")
        if self.client_cert is None and self.token_file is None:
            raise ValueError("set client_cert/client_key (mutual TLS) or token_file")
        if (self.lat is None) != (self.lon is None):
            raise ValueError("lat and lon go together")
        return self


class GeoConfig(_Strict):
    """Geolocation from a MaxMind-format database (``.mmdb``).

    With ``download: dbip`` the console fetches the free DB-IP Lite city database (CC BY 4.0,
    attribution shown on the map) at start and once a month. A database of your own (for example
    MaxMind GeoLite2, which needs a free account and key) can be given as ``path`` instead.
    """

    enabled: bool = True
    download: Literal["dbip", "none"] = "dbip"
    path: Path | None = None
    asn_path: Path | None = None
    attribution: str | None = None  # shown on the map when ``path`` is used
    cache_size: int = Field(65536, ge=1024, le=1_000_000)


class IocFeed(_Strict):
    """A list of malicious addresses or networks.

    Formats: ``lines`` (one address or CIDR per line, ``#`` and ``;`` start comments; the first
    field of a line counts, so most plain lists work) and ``spamhaus-json`` (one JSON object per
    line with a ``cidr`` field). ``header`` and ``key_file`` add a header with a key read from a
    file, for feeds that need one.
    """

    name: str
    url: str
    format: Literal["lines", "spamhaus-json"] = "lines"
    refresh_h: float = Field(6, ge=0.25, le=168)
    header: str | None = None
    key_file: Path | None = None
    license: str | None = None  # shown in the console next to the feed

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not NAME.match(value):
            raise ValueError("use letters, digits, '.', '_' or '-' (at most 64)")
        return value

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("IoC feeds are only fetched over https://")
        return value

    @model_validator(mode="after")
    def _key(self) -> IocFeed:
        if (self.header is None) != (self.key_file is None):
            raise ValueError("header and key_file go together")
        return self


#: Feeds the console offers without any key. Each one is downloaded by the console at run time
#: from its publisher and used under that publisher's terms; none is redistributed.
PRESETS: dict[str, IocFeed] = {
    "feodo": IocFeed(
        name="feodo",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        refresh_h=1,
        license="abuse.ch Feodo Tracker, CC0",
    ),
    "spamhaus-drop": IocFeed(
        name="spamhaus-drop",
        url="https://www.spamhaus.org/drop/drop_v4.json",
        format="spamhaus-json",
        refresh_h=12,
        license="Spamhaus DROP, free under the Spamhaus DROP terms of use",
    ),
}


class IocConfig(_Strict):
    presets: list[str] = Field(default_factory=lambda: ["feodo", "spamhaus-drop"])
    feeds: list[IocFeed] = Field(default_factory=list)
    max_entries: int = Field(2_000_000, ge=1000, le=20_000_000)

    @field_validator("presets")
    @classmethod
    def _presets(cls, value: list[str]) -> list[str]:
        unknown = sorted(set(value) - set(PRESETS))
        if unknown:
            raise ValueError(f"unknown preset {', '.join(unknown)} (known: {', '.join(PRESETS)})")
        return value

    def all_feeds(self) -> list[IocFeed]:
        feeds = [PRESETS[name] for name in self.presets] + list(self.feeds)
        names = [f.name for f in feeds]
        if len(names) != len(set(names)):
            raise ValueError("IoC feed names must be unique")
        return feeds


class WebConfig(_Strict):
    host: str = "0.0.0.0"  # noqa: S104 - published through the stack or a reverse proxy
    port: int = Field(8080, ge=1, le=65535)
    # Optional basic authentication: a file with "user:scrypt-hash" lines made by
    # ``flensburg-console hash-password``. Without it, put the console behind a reverse proxy
    # that authenticates.
    users_file: Path | None = None
    max_clients: int = Field(16, ge=1, le=256)
    # Records sent to a browser per second at most; the rest is counted as skipped.
    max_rate: int = Field(500, ge=10, le=10_000)


class ConsoleConfig(_Strict):
    title: str = "Flensburg - Console"
    antennas: list[AntennaSource] = Field(min_length=1)
    geo: GeoConfig = GeoConfig()
    ioc: IocConfig = IocConfig()
    web: WebConfig = WebConfig()
    data_dir: Path = Path("/var/lib/flensburg-console")
    # Enriched records kept in memory for browsers that connect later.
    buffer: int = Field(20_000, ge=100, le=500_000)

    @model_validator(mode="after")
    def _unique(self) -> ConsoleConfig:
        names = [a.name for a in self.antennas]
        if len(names) != len(set(names)):
            raise ValueError("antenna names must be unique")
        self.ioc.all_feeds()
        return self


def load_console_config(path: str | Path) -> ConsoleConfig:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be a mapping")
    try:
        return ConsoleConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}:\n{format_errors(exc)}") from exc
