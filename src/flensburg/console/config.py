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
    # iptoasn.com (public domain, IPv4) for the network owner when DB-IP has none; weekly.
    asn_fallback: bool = True


class IocFeed(_Strict):
    """A list of malicious addresses or networks.

    Formats: ``lines`` (one address or CIDR per line, ``#`` and ``;`` start comments; the first
    field of a line counts, so most plain lists work), ``spamhaus-json`` (one JSON object per
    line with a ``cidr`` field) and ``scored`` (address, then a number: how many lists name it,
    as in IPsum). For ``scored`` lists, an address counts as listed from ``min_score`` up; its
    score is shown and can be filtered on either way. ``header`` and ``key_file`` add a header
    with a key read from a file, for feeds that need one.
    """

    name: str
    url: str
    format: Literal["lines", "spamhaus-json", "scored"] = "lines"
    min_score: int = Field(1, ge=1, le=100)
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
    "ipsum": IocFeed(
        name="ipsum",
        url="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        format="scored",
        min_score=3,
        refresh_h=12,
        license="IPsum (stamparm), Unlicense",
    ),
}


class IocConfig(_Strict):
    presets: list[str] = Field(default_factory=lambda: ["feodo", "spamhaus-drop", "ipsum"])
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


class ResearchConfig(_Strict):
    """Known Internet-wide research scanners (Censys, Shodan, Shadowserver and others).

    The list is the OpenFilters "internet-scanners" collection (Unlicense), downloaded at run
    time as one archive; each network keeps the name of the organisation that scans from it.
    """

    enabled: bool = True
    url: str = "https://codeload.github.com/OpenFilters/internet-scanners/tar.gz/refs/heads/main"
    refresh_h: float = Field(24, ge=1, le=168)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("the scanner list is only fetched over https://")
        return value


class LookupConfig(_Strict):
    """On-demand lookups from the detail view of a source (never for every record)."""

    # Shodan InternetDB: open ports, tags and known vulnerabilities of an address. No key; free
    # for non-commercial use under Shodan's terms.
    internetdb: bool = True
    # Reverse DNS (PTR) of a source, checked forward, through the console's own resolver.
    rdns: bool = True
    # abuse.ch URLhaus: whether a server named in a payload is known to spread malware. Needs a
    # free abuse.ch Auth-Key, in a file; without it, these lookups are off.
    urlhaus_key_file: Path | None = None
    # RIPEstat (RIPE NCC, free): announced prefix, origin, RPKI, abuse contact, on request.
    ripestat: bool = True
    # Have I Been Pwned's Pwned Passwords: how often the passwords scanners try appear in
    # breaches. Only the first five characters of each password's SHA-1 hash are sent.
    pwned_passwords: bool = True
    cache_size: int = Field(4096, ge=16, le=100_000)
    cache_h: float = Field(12, ge=0.1, le=168)
    per_minute: int = Field(30, ge=1, le=600)


class HistoryConfig(_Strict):
    """Enriched records kept on disk (SQLite in data_dir), for restarts, exports and lists."""

    enabled: bool = True
    hours: int = Field(24, ge=1, le=24 * 30)
    max_mb: int = Field(300, ge=16, le=100_000)
    #: How many times the same SYN, session or login attempt of one source is stored in full; after
    #: that one row an hour stands for the rest. 0 stores every record.
    repeat_keep: int = Field(5, ge=0, le=100_000)


class Webhook(_Strict):
    """Where critical alerts go besides the page: ``json`` posts the alert as JSON (Home
    Assistant webhook triggers, most automation tools); ``ntfy`` posts the title and detail as
    text with ntfy's priority and tags headers (an ntfy topic URL)."""

    url: str = Field(pattern=r"^https?://[^\s]+$", max_length=500)
    format: Literal["json", "ntfy"] = "json"


class WatchEntry(_Strict):
    address: str = Field(min_length=2, max_length=50)  # an address or a CIDR network
    note: str = Field("", max_length=120)

    @field_validator("address")
    @classmethod
    def _address(cls, v: str) -> str:
        import ipaddress

        if "/" in v:
            ipaddress.ip_network(v.strip(), strict=False)
        else:
            ipaddress.ip_address(v.strip())
        return v.strip()


class AlertConfig(_Strict):
    enabled: bool = True
    # A source in an IoC list seen for the first time in the last ``history.hours``.
    new_listed_source: bool = True
    # With IPsum and the other big lists most scanners are listed, so an alert for each would
    # drown everything else: only those whose record reaches this interest level (0 = all) get
    # one, and the others are counted in one alert an hour.
    new_listed_min_level: int = Field(3, ge=0, le=3)
    listed_digest: bool = True
    # A destination port with ``spike_factor`` times its usual 5-minute volume (and at least
    # ``spike_min`` records).
    port_spike: bool = True
    spike_factor: float = Field(5.0, ge=1.5, le=100)
    spike_min: int = Field(50, ge=5, le=1_000_000)
    # A spike made by one source (or only by research scanners) for at least this share of
    # its records is one actor's sweep, not a trend: no alert. 1.0 alerts on all of them.
    spike_one_source_share: float = Field(0.8, ge=0.5, le=1.0)
    # Backscatter: responses from this many reflectors of one service in five minutes (a
    # reflection attack on this address), or errors about forged packets towards this many
    # victims. Once an hour per service.
    backscatter: bool = True
    backscatter_min_sources: int = Field(3, ge=1, le=10_000)
    # Data (a listener payload or a decoy) on a port that never had any before.
    new_data_port: bool = True
    # No alerts during the first minutes, while the console learns what is normal.
    warmup_min: int = Field(60, ge=0, le=24 * 60)
    keep: int = Field(500, ge=10, le=10_000)
    # A watched source raises a critical alert, then at most one every this many minutes.
    watch_repeat_min: int = Field(10, ge=1, le=24 * 60)
    # Critical alerts (watched addresses) are also posted to these addresses.
    webhooks: list[Webhook] = []


class IntelConfig(_Strict):
    """Reading payloads: indicators and known exploits are always on; this is the catalogue."""

    # CISA Known Exploited Vulnerabilities, downloaded daily (public domain).
    kev: bool = True
    # Address ranges that cloud providers publish, to tell rented servers apart.
    cloud: list[str] = Field(default_factory=lambda: ["aws", "gcp", "oracle", "digitalocean",
                                                      "linode"])
    # Tor exit relays, from the Tor Project.
    tor: bool = True
    # EPSS exploit probability (FIRST) for the CVEs of the known exploits, daily.
    epss: bool = True
    # MISP warninglists (CC0/BSD-2): research scanners, public resolvers, sinkholes, VPN exits,
    # data centres. Downloaded daily, one file per list (about 4 MB in all).
    warninglists: bool = True
    # More warninglists to load, by name (lists of addresses only).
    warninglists_extra: list[str] = []

    @field_validator("cloud")
    @classmethod
    def _known_providers(cls, value: list[str]) -> list[str]:
        known = ("aws", "gcp", "oracle", "digitalocean", "linode")
        unknown = [p for p in value if p not in known]
        if unknown:
            raise ValueError(f"unknown cloud providers {unknown}; known: {', '.join(known)}")
        return value


class VncConfig(_Strict):
    """Recovering VNC passwords that bots tried against the decoy, from the challenge and the
    response OpenCanary logs. The built-in pass (passwords seen elsewhere, VNC defaults) is
    always on; this adds an optional wordlist, cracked in the background.
    """

    # A password list, one per line, tried after the built-in candidates. Needs the optional
    # ``cryptography`` dependency; without it the wordlist is skipped.
    wordlist_file: Path | None = None
    # At most this many distinct 8-character keys from the file (it is deduplicated on the first
    # 8 characters, since VNC ignores the rest). About 0.3 KB each in memory; 20000 is light on
    # a Raspberry Pi, and larger lists give little more because VNC passwords are short.
    wordlist_max: int = Field(20_000, ge=0, le=5_000_000)
    # Per source, at most this many wordlist cracks an hour (each tries the whole list once).
    cracks_per_source_hour: int = Field(60, ge=0, le=100_000)


class MispConfig(_Strict):
    """Sightings sent to your own MISP instance: "this address was seen attacking a sensor".

    Off by default. Only addresses already in MISP as attributes get a sighting (MISP ignores the
    others), so nothing new is published: MISP learns that an indicator it has is active.
    """

    enabled: bool = False
    url: str = Field("", pattern=r"^(https?://[^\s]+)?$", max_length=300)
    # A file with the MISP automation key (a user with the "Sighter" role is enough).
    key_file: Path | None = None
    # A CA bundle for a MISP with a private certificate; ``verify_tls: false`` skips the check.
    ca_file: Path | None = None
    verify_tls: bool = True
    # The "source" field of each sighting.
    source: str = Field("flensburg", min_length=1, max_length=60)
    # Which records count: their interest level (0-3) or a malicious verdict tag.
    min_level: int = Field(2, ge=0, le=3)
    # Leave out declared research scanners.
    skip_research: bool = True
    interval_s: int = Field(300, ge=30, le=86_400)
    # An address gets at most one sighting in this many hours.
    repeat_h: float = Field(6, ge=0.1, le=168)
    max_per_batch: int = Field(500, ge=1, le=10_000)

    @model_validator(mode="after")
    def _complete(self) -> MispConfig:
        if self.enabled and (not self.url or self.key_file is None):
            raise ValueError("misp.enabled needs misp.url and misp.key_file")
        return self


class MemoryConfig(_Strict):
    """Long memory: one line per source and per pattern per day (``memory.db``)."""

    enabled: bool = True
    days: int = Field(30, ge=2, le=3650)
    # Compact daily counts (records, sources, categories, verdicts, levels, top countries/ASNs)
    # for long-term trends are kept this long — they cost a few MB a year, far less than the
    # per-source rows above, which stay at ``days``.
    trend_days: int = Field(730, ge=7, le=3650)
    # Hourly counts are kept this long for medium-term detail, then only the daily rollup remains.
    hour_days: int = Field(60, ge=2, le=3650)
    max_mb: int = Field(300, ge=16, le=100_000)
    # A pattern counts as new when first seen within these hours.
    new_hours: float = Field(24, ge=1, le=24 * 30)
    # Alert when a new pattern reaches this many sources (0: never).
    new_pattern_alert: int = Field(10, ge=0, le=1_000_000)
    # Alert when a tag (an exploit, a tool, logins...) has today at least 5 sources and three
    # times its usual number.
    trend_alert: bool = True


class PracticeConfig(_Strict):
    """Triage cases, daily missions and a logbook made from the traffic (``practice.db``)."""

    enabled: bool = True
    # A record at this interest level or above opens a case (one per source per day).
    case_level: int = Field(3, ge=1, le=3)
    cases_per_day: int = Field(20, ge=1, le=500)
    # Cases left unanswered for this many days are put away.
    open_days: int = Field(7, ge=1, le=365)


class CorrelationConfig(_Strict):
    """Source profiles and patterns (fingerprints, payloads, decoy actions, port sets).

    Kept in memory for ``history.hours``; each source takes about a kilobyte.
    """

    enabled: bool = True
    max_sources: int = Field(50_000, ge=1000, le=1_000_000)


class WebConfig(_Strict):
    host: str = "0.0.0.0"  # noqa: S104 - published through the stack or a reverse proxy
    port: int = Field(8080, ge=1, le=65535)
    # Optional basic authentication: a file with "user:scrypt-hash" lines made by
    # ``flensburg-console hash-password``. Without it, put the console behind a reverse proxy
    # that authenticates.
    users_file: Path | None = None
    # Optional token that lets firewalls read /api/export/ips.txt without the login
    # (``?token=``). At least 32 characters, in a file.
    export_token_file: Path | None = None
    max_clients: int = Field(16, ge=1, le=256)
    # Records sent to a browser per second on average; bursts up to 20 seconds' worth pass
    # through, what is left after that is counted as skipped.
    max_rate: int = Field(500, ge=10, le=10_000)
    # Read-only SQL over the history and the long memory, from the page (Query).
    sql: bool = True
    # "Open in CyberChef" next to payloads: the public site, or your own copy. Empty: no link.
    cyberchef_url: str = "https://gchq.github.io/CyberChef/"


class ConsoleConfig(_Strict):
    title: str = "Flensburg - Console"
    antennas: list[AntennaSource] = Field(min_length=1)
    geo: GeoConfig = GeoConfig()
    ioc: IocConfig = IocConfig()
    research: ResearchConfig = ResearchConfig()
    lookup: LookupConfig = LookupConfig()
    misp: MispConfig = MispConfig()
    vnc: VncConfig = VncConfig()
    history: HistoryConfig = HistoryConfig()
    alerts: AlertConfig = AlertConfig()
    correlation: CorrelationConfig = CorrelationConfig()
    memory: MemoryConfig = MemoryConfig()
    # Addresses and networks always watched (more can be added from the page).
    watch: list[WatchEntry] = []
    practice: PracticeConfig = PracticeConfig()
    intel: IntelConfig = IntelConfig()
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
