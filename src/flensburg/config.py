"""Configuration model and validation.

The configuration is a single YAML file. Unknown keys are rejected, every limit has a safe
default, and each TCP port has at most one handler. Validation errors are meant to be read by a
person, so they name the offending port or field.
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

PORT_MIN = 1
PORT_MAX = 65535

# OpenCanary modules flensburg may enable. UDP-based modules (ntp, snmp, tftp, sip over UDP) are
# left out on purpose: they answer, and an answering UDP service can be abused for amplification.
# The portscan module is left out because the flensburg SYN sniffer replaces it.
OPENCANARY_TCP_MODULES = frozenset(
    {"ftp", "telnet", "mssql", "mysql", "rdp", "vnc", "redis", "http", "httpproxy", "git", "ssh"}
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def parse_port_spec(value: Any) -> list[int]:
    """Turn ``22``, ``"8000-8010"`` or a list of those into a sorted list of ports."""
    items = value if isinstance(value, list) else [value]
    ports: set[int] = set()
    for item in items:
        if isinstance(item, bool):
            raise ValueError(f"invalid port {item!r}")
        if isinstance(item, int):
            lo = hi = item
        elif isinstance(item, str) and item.strip():
            text = item.strip()
            if "-" in text:
                left, _, right = text.partition("-")
                if not (left.strip().isdigit() and right.strip().isdigit()):
                    raise ValueError(f"invalid port range {item!r}")
                lo, hi = int(left), int(right)
            elif text.isdigit():
                lo = hi = int(text)
            else:
                raise ValueError(f"invalid port {item!r}")
        else:
            raise ValueError(f"invalid port {item!r}")
        if lo > hi:
            raise ValueError(f"invalid port range {item!r}: start is after end")
        if lo < PORT_MIN or hi > PORT_MAX:
            raise ValueError(f"port out of range {item!r} (allowed {PORT_MIN}-{PORT_MAX})")
        ports.update(range(lo, hi + 1))
    return sorted(ports)


PortList = Annotated[list[int], Field(min_length=1)]


class HandlerKind(StrEnum):
    TARPIT = "tarpit"
    OPENCANARY = "opencanary"
    LISTENER = "listener"
    SHELL = "shell"
    SYN = "syn"


class TarpitStyle(StrEnum):
    SSH = "ssh"
    HTTP = "http"
    SMTP = "smtp"
    BANNER = "banner"


class PortRule(_Strict):
    """One handler for one or more TCP ports."""

    ports: PortList
    handler: HandlerKind
    style: TarpitStyle | None = None
    module: str | None = None

    @field_validator("ports", mode="before")
    @classmethod
    def _ports(cls, v: Any) -> list[int]:
        return parse_port_spec(v)

    @model_validator(mode="after")
    def _options_match_handler(self) -> PortRule:
        where = f"ports {_fmt_ports(self.ports)}"
        if self.handler is HandlerKind.TARPIT:
            if self.style is None:
                raise ValueError(f"{where}: a tarpit needs a style ({', '.join(TarpitStyle)})")
        elif self.style is not None:
            raise ValueError(f"{where}: 'style' only applies to the tarpit handler")

        if self.handler is HandlerKind.OPENCANARY:
            if self.module is None:
                raise ValueError(f"{where}: an opencanary rule needs a module")
            if self.module not in OPENCANARY_TCP_MODULES:
                allowed = ", ".join(sorted(OPENCANARY_TCP_MODULES))
                raise ValueError(f"{where}: unknown or disallowed module {self.module!r} "
                                 f"(allowed: {allowed})")
            if len(self.ports) != 1:
                raise ValueError(f"{where}: an opencanary module listens on exactly one port")
        elif self.module is not None:
            raise ValueError(f"{where}: 'module' only applies to the opencanary handler")
        return self


class PortsConfig(_Strict):
    #: Ports of real services on the same public address. They are never handled or recorded.
    exclude: list[int] = Field(default_factory=list)
    #: What happens on every forwarded port that no rule names.
    default_handler: Literal["syn"] = "syn"
    rules: list[PortRule] = Field(default_factory=list)

    @field_validator("exclude", mode="before")
    @classmethod
    def _exclude(cls, v: Any) -> list[int]:
        return parse_port_spec(v) if v not in (None, []) else []

    @model_validator(mode="after")
    def _one_handler_per_port(self) -> PortsConfig:
        owner: dict[int, int] = {}
        excluded = set(self.exclude)
        for index, rule in enumerate(self.rules):
            for port in rule.ports:
                if port in excluded:
                    raise ValueError(f"port {port} is excluded but rule #{index + 1} handles it")
                if port in owner:
                    raise ValueError(
                        f"port {port} has two handlers (rules #{owner[port] + 1} and #{index + 1})"
                    )
                owner[port] = index
        return self

    def handler_for(self, port: int) -> PortRule | None:
        """Return the rule for ``port``, or ``None`` for excluded and SYN-only ports."""
        for rule in self.rules:
            if port in rule.ports:
                return rule
        return None


class _DatagramConfig(_Strict):
    enabled: bool = False
    # A flood (backscatter from a DDoS can be thousands of packets a second) must not fill the
    # archive: beyond these limits packets are only counted.
    max_per_s: int = Field(50, ge=1, le=10_000)
    max_per_source_per_min: int = Field(20, ge=1, le=10_000)


class UdpConfig(_DatagramConfig):
    """UDP is record-only: flensburg never answers a UDP packet.

    Replies to this host's own traffic (its DNS and NTP queries) are recognised from the
    datagrams it sent and are not recorded.
    """

    #: Destination ports to record; empty means all of them.
    ports: list[int] = Field(default_factory=list)
    #: Bytes of the payload kept (base64 in ``bytes_b64``).
    payload_bytes: int = Field(2048, ge=0, le=8192)

    @field_validator("ports", mode="before")
    @classmethod
    def _ports(cls, v: Any) -> list[int]:
        return parse_port_spec(v) if v not in (None, []) else []


class IcmpConfig(_DatagramConfig):
    """ICMP and ICMPv6 addressed to this host, recorded and never answered by flensburg.

    Errors (unreachable, time exceeded) quote the packet that caused them: when that packet
    claims to come from this host but this host never sent it, someone used its address as a
    forged source. Replies to this host's own traffic are not recorded.
    """


class TarpitConfig(_Strict):
    max_connections: int = Field(512, ge=1, le=10_000)
    max_per_source: int = Field(4, ge=1, le=100)
    max_duration_s: int = Field(3600, ge=10, le=86_400)
    interval_s: float = Field(10.0, ge=0.5, le=300)
    #: Upper bound on bytes per second sent by all tarpits together.
    max_bytes_per_s: int = Field(8192, ge=64, le=10_000_000)


class ListenerConfig(_Strict):
    read_limit_bytes: int = Field(8192, ge=64, le=65_536)
    read_timeout_s: float = Field(10.0, ge=1, le=120)
    max_connections: int = Field(256, ge=1, le=10_000)
    max_per_source: int = Field(8, ge=1, le=100)
    #: Record usernames and passwords that clients try. Off unless the operator turns it on.
    capture_credentials: bool = False


# Factory passwords of routers, cameras and DVRs that Telnet bots try first.
DEFAULT_SHELL_LOGINS = [
    ("root", "xc3511"), ("root", "vizxv"), ("root", "admin"), ("admin", "admin"),
    ("root", "888888"), ("root", "xmhdipc"), ("root", "default"), ("root", "juantech"),
    ("root", "123456"), ("root", "54321"), ("support", "support"), ("root", ""),
    ("admin", "password"), ("root", "root"), ("root", "12345"), ("user", "user"),
    ("admin", ""), ("root", "pass"), ("admin", "admin1234"), ("root", "1111"),
    ("admin", "smcadmin"), ("admin", "1111"), ("root", "666666"), ("root", "password"),
    ("root", "1234"), ("root", "klv123"), ("Administrator", "admin"), ("service", "service"),
    ("supervisor", "supervisor"), ("guest", "guest"), ("guest", "12345"), ("admin1", "password"),
    ("administrator", "1234"), ("666666", "666666"), ("888888", "888888"), ("ubnt", "ubnt"),
    ("root", "klv1234"), ("root", "Zte521"), ("root", "hi3518"), ("root", "jvbzd"),
    ("root", "anko"), ("root", "zlxx."), ("root", "7ujMko0vizxv"), ("root", "7ujMko0admin"),
    ("root", "system"), ("root", "ikwb"), ("root", "dreambox"), ("root", "user"),
    ("root", "realtek"), ("root", "00000000"), ("admin", "1111111"), ("admin", "1234"),
    ("admin", "12345"), ("admin", "54321"), ("admin", "123456"), ("admin", "7ujMko0admin"),
    ("admin", "pass"), ("admin", "meinsm"), ("tech", "tech"),
    # Factory logins of ISP routers and DVRs that bots tried on the antenna (December 2026).
    ("cuadmin", "cuadmin"), ("e8ehome", "e8ehome"), ("keomeo", "keomeo"),
    ("root", "Fireitup"), ("root", "2010vesta"), ("root", "Admin"), ("support", "1234"),
    ("guest", "123456"), ("admin", "v2mprt"), ("admin", "1234567890"), ("admin", "qwaszxpo"),
    ("super", "PhrQjGzk"), ("telecomadmin", "admintelecom"), ("useradmin", "useradmin"),
]


class ShellConfig(_Strict):
    """The make-believe BusyBox shell behind Telnet (handler ``shell``)."""

    #: Who gets in: "listed" only the factory passwords below; "third" also anyone on the
    #: third try (bots that test a wrong password first see a real refusal); "any" everyone.
    login: Literal["listed", "third", "any"] = "third"
    accept: list[tuple[str, str]] = Field(default_factory=lambda: list(DEFAULT_SHELL_LOGINS))
    hostname: str = Field("dvrdvs", pattern=r"^[A-Za-z0-9-]{1,32}$")
    busybox_version: str = Field("1.19.4 (2016-08-19 09:15:42 CST)", max_length=60)
    session_timeout_s: float = Field(120, ge=10, le=900)
    idle_timeout_s: float = Field(30, ge=5, le=300)
    max_commands: int = Field(100, ge=5, le=1000)
    max_input_bytes: int = Field(16384, ge=1024, le=262_144)
    max_connections: int = Field(64, ge=1, le=1000)
    max_per_source: int = Field(4, ge=1, le=50)
    #: Record the passwords bots log in with. Off unless the operator turns it on.
    capture_credentials: bool = False


class OpenCanaryConfig(_Strict):
    enabled: bool = False
    #: OpenCanary's JSON log file, shared read-only with flensburg.
    log_path: Path = Path("/var/log/opencanary/opencanary.log")
    #: Size at which OpenCanary rotates its log (one backup is kept).
    log_max_bytes: int = Field(32 * 1024**2, ge=1024**2, le=1024**3)
    #: How long the log may stay silent before the status reports it as stale.
    stale_after_s: int = Field(3600, ge=60)
    #: Keep the usernames and passwords that decoys collect. Off unless the operator turns it on.
    capture_credentials: bool = False


class ArchiveConfig(_Strict):
    path: Path = Path("/var/lib/flensburg/archive")
    retention_days: int = Field(7, ge=1, le=90)
    max_bytes: int = Field(2 * 1024**3, ge=16 * 1024**2)


class SummaryConfig(_Strict):
    window_s: int = Field(300, ge=60, le=86_400)
    #: Sources tracked in one window; past it, further sources are counted but not summarised.
    max_sources: int = Field(50_000, ge=100, le=1_000_000)
    #: Distinct ports listed per source in a summary; the rest are only counted.
    max_ports: int = Field(64, ge=1, le=1024)


class FeedConfig(_Strict):
    enabled: bool = True
    host: str = "0.0.0.0"  # noqa: S104 - the firewall decides who reaches it
    port: int = Field(8843, ge=PORT_MIN, le=PORT_MAX)
    tls_cert: Path | None = None
    tls_key: Path | None = None
    #: CA that signs client certificates. Setting it turns on mutual TLS.
    client_ca: Path | None = None
    #: File with one bearer token per line.
    tokens_file: Path | None = None
    #: Addresses or networks allowed to query the feed. Empty means any.
    allow_from: list[str] = Field(default_factory=list)
    max_limit: int = Field(5000, ge=1, le=100_000)
    requests_per_minute: int = Field(120, ge=1, le=10_000)
    #: Open /v1/stream connections at the same time.
    max_streams: int = Field(8, ge=1, le=256)
    #: Most recent records kept in memory to serve streams without reading the archive.
    stream_buffer: int = Field(20_000, ge=1000, le=500_000)

    @field_validator("allow_from")
    @classmethod
    def _networks(cls, v: list[str]) -> list[str]:
        for item in v:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ValueError(f"allow_from: {item!r} is not an address or network") from exc
        return v

    @model_validator(mode="after")
    def _secure_by_default(self) -> FeedConfig:
        if not self.enabled:
            return self
        if (self.tls_cert is None) != (self.tls_key is None):
            raise ValueError("feed: tls_cert and tls_key go together")
        if self.tls_cert is None:
            raise ValueError("feed: TLS is required (set tls_cert and tls_key)")
        if self.client_ca is None and self.tokens_file is None:
            raise ValueError("feed: set client_ca (mutual TLS) or tokens_file, or both")
        if self.client_ca is None and not self.allow_from:
            raise ValueError("feed: with tokens only, allow_from must list who may query the feed")
        return self


class PushConfig(_Strict):
    """Optional push to a webhook. Meant for labs; from a DMZ, prefer the pull feed."""

    enabled: bool = False
    url: str | None = None
    #: Bearer token sent in the Authorization header (first non-comment line of the file).
    token_file: Path | None = None
    #: CA that signs the receiver's certificate; the system store is used when unset.
    ca_file: Path | None = None
    #: Client certificate and key, for receivers that require mutual TLS.
    client_cert: Path | None = None
    client_key: Path | None = None
    #: Which records to send: everything, or only summaries.
    records: Literal["all", "summary"] = "all"
    batch_size: int = Field(500, ge=1, le=50_000)
    #: Records per second; 0 means no limit (load tests only).
    max_rate: int = Field(1000, ge=0)
    timeout_s: float = Field(30.0, ge=1, le=300)

    @model_validator(mode="after")
    def _needs_https(self) -> PushConfig:
        if self.enabled:
            if not self.url:
                raise ValueError("push: url is required when push is enabled")
            if not self.url.startswith("https://"):
                raise ValueError("push: url must use https://")
            if (self.client_cert is None) != (self.client_key is None):
                raise ValueError("push: client_cert and client_key go together")
        return self


class DebugOutputConfig(_Strict):
    """Local copies of the records, for testing and debugging. Off by default."""

    stdout: bool = False
    file: Path | None = None
    file_max_bytes: int = Field(64 * 1024**2, ge=1024**2, le=4 * 1024**3)

    @property
    def enabled(self) -> bool:
        return self.stdout or self.file is not None


class Mode(StrEnum):
    RAW = "raw"
    SUMMARY = "summary"
    BOTH = "both"


class BudgetConfig(_Strict):
    #: Memory the flensburg process may use. Past it, flensburg drops and counts instead of growing.
    memory_mb: int = Field(256, ge=64, le=8192)
    #: Records waiting to be written. A full queue drops new records and counts them.
    queue_max: int = Field(50_000, ge=1000, le=5_000_000)
    #: Seconds between statistics lines on standard error; 0 turns them off.
    stats_interval_s: int = Field(60, ge=0, le=3600)


class SensorConfig(_Strict):
    name: str = Field("flensburg", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    interface: str = Field("eth0", min_length=1, max_length=15)


class Config(_Strict):
    version: Literal[1] = 1
    sensor: SensorConfig = Field(default_factory=SensorConfig)
    mode: Mode = Mode.BOTH
    ports: PortsConfig = Field(default_factory=PortsConfig)
    udp: UdpConfig = Field(default_factory=UdpConfig)
    icmp: IcmpConfig = Field(default_factory=IcmpConfig)
    tarpit: TarpitConfig = Field(default_factory=TarpitConfig)
    listener: ListenerConfig = Field(default_factory=ListenerConfig)
    shell: ShellConfig = Field(default_factory=ShellConfig)
    opencanary: OpenCanaryConfig = Field(default_factory=OpenCanaryConfig)
    archive: ArchiveConfig = Field(default_factory=ArchiveConfig)
    summary: SummaryConfig = Field(default_factory=SummaryConfig)
    feed: FeedConfig = Field(default_factory=FeedConfig)
    push: PushConfig = Field(default_factory=PushConfig)
    debug_output: DebugOutputConfig = Field(default_factory=DebugOutputConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)

    @model_validator(mode="after")
    def _cross_checks(self) -> Config:
        uses_canary = any(r.handler is HandlerKind.OPENCANARY for r in self.ports.rules)
        if uses_canary and not self.opencanary.enabled:
            raise ValueError("ports: opencanary rules are set but opencanary.enabled is false")
        if self.feed.enabled and self.ports.handler_for(self.feed.port) is not None:
            raise ValueError(f"feed: port {self.feed.port} is also a handler port")
        if self.feed.enabled and self.feed.port not in self.ports.exclude:
            raise ValueError(
                f"feed: add port {self.feed.port} to ports.exclude, so the feed is never "
                "recorded as a scan and the firewall forward can leave it out"
            )
        if not (self.feed.enabled or self.push.enabled or self.debug_output.enabled):
            raise ValueError("enable the feed, push or debug_output: otherwise nothing leaves "
                             "the sensor")
        return self


class ConfigError(Exception):
    """The configuration file could not be read or is not valid."""


def load_config(path: str | Path) -> Config:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be a mapping")
    if "feed" not in data:
        raise ConfigError(f"{path}: a 'feed' section is required (or set feed.enabled: false)")
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}:\n{format_errors(exc)}") from exc


def format_errors(exc: ValidationError) -> str:
    """One readable line per problem: ``ports.rules.0: a tarpit needs a style``."""
    lines = []
    for err in exc.errors():
        where = ".".join(str(part) for part in err["loc"]) or "(top level)"
        msg = err["msg"].removeprefix("Value error, ")
        lines.append(f"  {where}: {msg}")
    return "\n".join(lines)


def _fmt_ports(ports: list[int]) -> str:
    """Compact form for messages: ``22,25,8000-8010``."""
    if not ports:
        return ""
    parts: list[str] = []
    start = prev = ports[0]
    for port in ports[1:]:
        if port == prev + 1:
            prev = port
            continue
        parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = port
    parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def exposed_services(cfg: Config) -> dict[str, list[int]]:
    """What answers on which TCP port: "listener", "tarpit/ssh", "opencanary/ftp"..."""
    by_kind: dict[str, list[int]] = {}
    for rule in cfg.ports.rules:
        label = rule.handler.value
        if rule.handler is HandlerKind.TARPIT and rule.style:
            label = f"tarpit/{rule.style.value}"
        elif rule.handler is HandlerKind.OPENCANARY and rule.module:
            label = f"opencanary/{rule.module}"
        by_kind.setdefault(label, []).extend(rule.ports)
    return {k: sorted(set(v)) for k, v in sorted(by_kind.items())}
