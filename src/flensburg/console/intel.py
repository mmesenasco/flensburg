"""What a payload says: addresses it points to, and known exploits it matches.

Nothing here downloads or contacts anything found in a payload. Indicators are only read out of
the bytes the antenna recorded, so a person can see that many sources point to the same
distribution server; exploit names come from a small, hand-written list of well-known patterns
and are hints, not detections.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import ipaddress
import json
import re
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

MAX_TEXT = 65_536
MAX_URLS = 10

URL = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s\"'<>;|`\\)(]{3,200}")
COMMAND = re.compile(
    r"(?i)\b(?:wget|curl|tftp|ftpget|busybox\s+wget|busybox\s+tftp)\b[^;|&\n`]{0,160}")
HOST_TOKEN = re.compile(
    r"(?<![\w.-])((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})"
    r"(?::\d{1,5})?(?=[/\s;|&'\"`]|$)", re.IGNORECASE)
SHELL = re.compile(r"(?i)(?:\bchmod\s+[0-7+x]|\bsh\s|/bin/(?:ba)?sh|\bbusybox\b|>\s*/tmp/|"
                   r"\|\s*sh\b|\$\(|`)")

# Namespaces and schemas that exploits carry in their XML or SOAP bodies: not destinations.
IGNORED_HOSTS = {"schemas.xmlsoap.org", "www.w3.org", "w3.org", "purl.org", "upnp.org",
                 "schemas.upnp.org", "purenetworks.com", "www.purenetworks.com",
                 "schemas.microsoft.com", "www.example.com", "example.com", "localhost"}


def payload_text(detail: dict[str, Any]) -> str:
    """Everything readable a record carries, decoded once."""
    parts: list[str] = []
    data = detail.get("data_b64")
    if isinstance(data, str):
        with contextlib.suppress(binascii.Error, ValueError):
            parts.append(base64.b64decode(data, validate=False)[:MAX_TEXT].decode("latin-1"))
    elif isinstance(detail.get("text"), str):
        parts.append(detail["text"])
    for key in ("path", "user_agent"):
        value = detail.get(key)
        if isinstance(value, str):
            parts.append(value)
            parts.append(urllib.parse.unquote(urllib.parse.unquote(value)))
    logdata = detail.get("logdata")
    if isinstance(logdata, dict):
        parts.append(json.dumps(logdata, ensure_ascii=False))
    return "\n".join(parts)[:MAX_TEXT]


def _host_ok(host: str, own_hosts: set[str]) -> bool:
    host = host.lower().strip(".")
    if not host or host in IGNORED_HOSTS or host in own_hosts:
        return False
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            return False
    labels = host.split(".")
    # Not a file name such as bins.sh or a.out: the last label must look like a domain.
    return len(labels) >= 2 and labels[-1].isalpha() and labels[-1] not in {
        "sh", "bin", "arm", "arm7", "mips", "mpsl", "x86", "exe", "php", "cgi", "html", "xml",
        "jpg", "png", "txt", "asp", "aspx", "jsp", "js", "css", "env", "conf", "ini", "log"}


def indicators(detail: dict[str, Any]) -> dict[str, Any] | None:
    """URLs and hosts a payload points to, and whether it looks like a download-and-run."""
    text = payload_text(detail)
    if not text:
        return None
    own = {str(detail.get("host", "")).split(":")[0].lower()}
    urls: list[str] = []
    hosts: list[str] = []
    for m in URL.finditer(text):
        url = m.group(0).rstrip(".,")
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if _host_ok(host, own) and url not in urls:
            urls.append(url)
            if host not in hosts:
                hosts.append(host)
        if len(urls) >= MAX_URLS:
            break
    commands = [m.group(0) for m in COMMAND.finditer(text)][:5]
    for cmd in commands:
        for m in HOST_TOKEN.finditer(cmd):
            host = m.group(1).lower()
            if _host_ok(host, own) and host not in hosts:
                hosts.append(host)
    if not urls and not hosts:
        return None
    return {"urls": urls, "hosts": hosts[:MAX_URLS],
            "dropper": bool(commands or SHELL.search(text))}


# -- known exploits ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Signature:
    id: str
    name: str
    cves: tuple[str, ...]
    path: re.Pattern | None = None
    text: re.Pattern | None = None
    ports: tuple[int, ...] = ()
    kind: str = "exploit"  # exploit, or recon for probes that only look for something
    # Set by misdirected() on what a decoy logged as a user name, never matched on payloads.
    manual: bool = False

    def matches(self, path: str, text: str, port: int | None) -> bool:
        if self.manual:
            return False
        if self.ports and port not in self.ports and not (self.path and self.path.search(path)):
            return False
        if self.path is not None and not self.path.search(path):
            return False
        return self.text is None or bool(self.text.search(text))


def _p(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


SIGNATURES: tuple[Signature, ...] = (
    Signature("huawei-hg532", "Huawei HG532 UPnP command injection", ("CVE-2017-17215",),
              path=_p(r"/ctrlt/DeviceUpgrade_1")),
    Signature("realtek-upnp", "Realtek SDK miniigd UPnP command injection", ("CVE-2014-8361",),
              path=_p(r"/picsdesc\.xml"), text=_p(r"NewInternalClient")),
    Signature("tr064-ntp", "TR-064 NewNTPServer command injection (Eir D1000 and others)",
              ("CVE-2016-10372",), text=_p(r"NewNTPServer\d.{0,80}(?:`|\$\()")),
    Signature("gpon-dasan", "Dasan GPON router authentication bypass and command injection",
              ("CVE-2018-10561", "CVE-2018-10562"), path=_p(r"/GponForm/diag_Form")),
    Signature("thinkphp-rce", "ThinkPHP 5 remote code execution",
              ("CVE-2018-20062", "CVE-2019-9082"), text=_p(r"invokefunction|\\think\\app")),
    Signature("phpunit-eval", "PHPUnit eval-stdin.php code execution", ("CVE-2017-9841",),
              path=_p(r"phpunit/src/Util/PHP/eval-stdin\.php")),
    Signature("apache-traversal", "Apache HTTP Server 2.4.49/50 path traversal",
              ("CVE-2021-41773", "CVE-2021-42013"),
              path=_p(r"/(?:cgi-bin|icons)/(?:\.%2e|%2e%2e|\.%%32%65|%%32%65)")),
    Signature("log4shell", "Log4j JNDI lookup (Log4Shell)", ("CVE-2021-44228",),
              text=_p(r"\$\{\s*jndi\s*:")),
    Signature("spring4shell", "Spring Framework class loader manipulation (Spring4Shell)",
              ("CVE-2022-22965",), text=_p(r"class\.module\.classLoader")),
    Signature("confluence-ognl", "Atlassian Confluence OGNL injection", ("CVE-2022-26134",),
              path=_p(r"^/(?:%24|\$)%7B|^/\$\{")),
    Signature("f5-icontrol", "F5 BIG-IP iControl REST authentication bypass",
              ("CVE-2022-1388",), path=_p(r"/mgmt/tm/util/bash")),
    Signature("citrix-adc", "Citrix ADC / Gateway path traversal", ("CVE-2019-19781",),
              path=_p(r"/vpn/\.\./vpns/|/vpns/cfg/smb\.conf")),
    Signature("fortios-traversal", "FortiOS SSL VPN path traversal", ("CVE-2018-13379",),
              path=_p(r"/remote/fgt_lang\?lang=/\.\./")),
    Signature("pulse-traversal", "Pulse Connect Secure file read", ("CVE-2019-11510",),
              path=_p(r"/dana-na/\.\./")),
    Signature("ivanti-cs", "Ivanti Connect Secure authentication bypass and injection",
              ("CVE-2023-46805", "CVE-2024-21887"),
              path=_p(r"/api/v1/totp/user-backup-code/\.\./")),
    Signature("cisco-iosxe", "Cisco IOS XE web UI privilege escalation", ("CVE-2023-20198",),
              path=_p(r"/webui/logoutconfirm\.html\?logon_hash=")),
    Signature("vbulletin-widget", "vBulletin widget_php remote code execution", ("CVE-2019-16759",),
              text=_p(r"widgetConfig\[code\]|ajax/render/widget_php")),
    Signature("drupalgeddon2", "Drupal Form API remote code execution (Drupalgeddon 2)",
              ("CVE-2018-7600",), text=_p(r"element_parents=|_triggering_element_name")),
    Signature("shellshock", "Bash function export (Shellshock)", ("CVE-2014-6271",),
              text=_p(r"\(\)\s*\{\s*:?\s*;?\s*\}\s*;")),
    Signature("hikvision-sdk", "Hikvision web server command injection", ("CVE-2021-36260",),
              path=_p(r"/SDK/webLanguage")),
    Signature("dlink-hnap", "D-Link HNAP SOAPAction command injection", ("CVE-2015-2051",),
              text=_p(r"HNAP1/[^\s]*`")),
    Signature("jaws-dvr", "MVPower DVR (JAWS) web shell", (),
              path=_p(r"^/shell\?")),
    Signature("linksys-themoon", "Linksys E-series tmUnblock.cgi (TheMoon worm)", (),
              path=_p(r"/tmUnblock\.cgi|/hndUnblock\.cgi")),
    Signature("netgear-setup", "Netgear DGN setup.cgi command execution", (),
              path=_p(r"setup\.cgi\?.*todo=syscmd")),
    Signature("docker-api", "Docker Engine API on an open port: container create", (),
              path=_p(r"/containers/create|/v1\.\d+/containers/"), kind="exploit"),
    Signature("adb-connect", "Android Debug Bridge connection on an open port", (),
              text=_p(r"^CNXN|host::"), ports=(5555,)),
    # A proxy test: icanhazip.com, api.ipinfo.io and the like answer with the caller's
    # address, so the client learns whether the service relays for anybody.
    Signature("open-proxy-http", "Open proxy test (HTTP CONNECT)", (),
              text=re.compile(r"\ACONNECT \S+:\d+ HTTP/"), kind="recon"),
    Signature("env-hunt", "Looking for leaked secrets (.env, .git, config files)", (),
              path=_p(r"/\.env\b|/\.git/|/\.aws/|/config\.json|/\.DS_Store|/wp-config\.php"),
              kind="recon"),
    Signature("phpmyadmin", "Looking for phpMyAdmin", (),
              path=_p(r"/(?:phpmyadmin|pma|myadmin|phpMyAdmin)[/\b]"), kind="recon"),
    Signature("wordpress", "Looking for WordPress logins and plugins", (),
              path=_p(r"/wp-login\.php|/xmlrpc\.php|/wp-content/plugins/"), kind="recon"),
    Signature("boaform", "OptiLink / Boa router login form", (),
              path=_p(r"/boaform/admin/formLogin"), kind="recon"),
    Signature("sap-metadatauploader", "SAP NetWeaver Visual Composer unauthenticated upload",
              ("CVE-2025-31324",), path=_p(r"/developmentserver/metadatauploader")),
    Signature("gitlab-exiftool", "GitLab ExifTool RCE", ("CVE-2021-22205",),
              path=_p(r"/uploads/user|/-/graphql"), text=_p(r"ExifTool|DjVu|AT&TFORM")),
    Signature("screenconnect", "Looking for ScreenConnect remote access", (),
              path=_p(r"ScreenConnect\.ClientSetup|/SetupWizard\.aspx"), kind="recon"),
    Signature("pulsar-admin", "Apache Pulsar admin API on an open port", (),
              path=_p(r"/admin/v2/(?:clusters|tenants|namespaces|brokers)"), kind="recon"),
    Signature("frp-tunnel", "frp reverse-tunnel probe", (),
              text=_p(r"/~!frp|\bfrpc?\b.{0,16}(?:tcp|proxy|token)"), kind="recon"),
    Signature("metabase-setup", "Metabase setup-token RCE", ("CVE-2023-38646",),
              path=_p(r"/api/setup/validate|/api/session/properties")),
    Signature("geoserver-ognl", "GeoServer OGNL injection", ("CVE-2024-36401",),
              path=_p(r"/geoserver/.*(?:ows|wfs|wms).*exec|property\w*=.*exec\(")),
)


LOOKUP = re.compile(  # never unwraps ${jndi:...} itself
    r"\$\{(?!\s*jndi)[^${}]*?:-?([^${}:]*)\}")


def unwrap_lookups(text: str) -> str:
    """Undo the ${lower:j}${::-n}di disguises Log4Shell probes use, a few levels deep."""
    for _ in range(4):
        new = LOOKUP.sub(lambda m: m.group(1), text)
        if new == text:
            break
        text = new
    return text


def match_exploits(detail: dict[str, Any], port: int | None) -> list[Signature]:
    """Known exploits and probes a payload looks like (usually none, sometimes one)."""
    path = str(detail.get("path", ""))
    path_decoded = urllib.parse.unquote(path)
    text = payload_text(detail)
    if "${" in text:
        text += "\n" + unwrap_lookups(text)
    out = []
    for sig in SIGNATURES:
        if sig.matches(path, text, port) or (path_decoded != path
                                             and sig.matches(path_decoded, text, port)):
            out.append(sig)
    return out


# What scanners send to a port expecting another service. A decoy that waits for a user name
# logs the first line it gets, so an HTTP request or a TLS hello ends up as a "user name": it is
# a probe, not a login. (The names are ours; nmap's service probes describe the same habit.)
MISDIRECTED: tuple[tuple[str, str, re.Pattern], ...] = (
    ("open-proxy-http", "Open proxy test (HTTP CONNECT)",
     re.compile(r"\ACONNECT \S+:\d+ HTTP/[0-9.]+")),
    ("wrong-port-http", "HTTP request sent to another service",
     re.compile(r"\A(?:GET|POST|HEAD|OPTIONS|PUT|CONNECT) \S+ HTTP/[0-9.]+")),
    ("wrong-port-tls", "TLS handshake sent to another service",
     re.compile(r"\A\x16\x03[\x00-\x04]")),
    ("wrong-port-ssh", "SSH greeting sent to another service", re.compile(r"\ASSH-\d\.\d-")),
    ("wrong-port-rpc", "Sun RPC (portmapper) call sent to another service",
     re.compile(r"\A\x80\x00\x00|\x00\x01\x86\xa0", re.DOTALL)),
    ("wrong-port-rdp", "RDP connection request sent to another service",
     re.compile(r"\A\x03\x00\x00.{2}[\x06-\x7f]\xe0", re.DOTALL)),
    ("wrong-port-smb", "SMB negotiation sent to another service",
     re.compile(r"\A\x00\x00.{2}[\xfe\xff]SMB", re.DOTALL)),
    ("wrong-port-sip", "SIP request sent to another service",
     re.compile(r"\A(?:OPTIONS|REGISTER|INVITE) sip:")),
    ("open-proxy", "Open proxy test (SOCKS)",
     re.compile(r"\A(?:\x05[\x01-\x09][\x00-\x09\x80]|\x04[\x01\x02]..)", re.DOTALL)),
    ("wrong-port-redis", "Redis command sent to another service",
     re.compile(r"\A(?:\*\d+\r\n\$\d|(?:PING|INFO|COMMAND DOCS|CONFIG GET)\r\n)", re.I)),
    ("wrong-port-mongo", "MongoDB message sent to another service",
     re.compile(r"\A.{12}(?:\xdd|\xd4)\x07\x00\x00", re.DOTALL)),
    ("wrong-port-ldap", "LDAP bind sent to another service",
     re.compile(r"\A\x30.\x02\x01.\x60", re.DOTALL)),
    ("wrong-port-mssql", "MS-SQL (TDS) pre-login sent to another service",
     re.compile(r"\A\x12[\x00-\x02]..\x00\x00", re.DOTALL)),
    ("wrong-port-tns", "Oracle TNS connect sent to another service",
     re.compile(r"\A..\x00\x00\x01.{3}.*\((?:DESCRIPTION|CONNECT_DATA)=", re.DOTALL)),
    ("wrong-port-iscsi", "iSCSI login sent to another service",
     re.compile(r"\A[\x03\x43].{47}.*(?:InitiatorName|SessionType)=", re.DOTALL)),
    ("sip-invite", "SIP call attempt (looking for an open phone exchange)",
     re.compile(r"\AINVITE \S+ SIP/2")),
    ("sip-register", "SIP registration attempt", re.compile(r"\AREGISTER \S+ SIP/2")),
    ("sip-options", "SIP OPTIONS (looking for phone exchanges)",
     re.compile(r"\AOPTIONS \S+ SIP/2")),
    ("frp-login", "frp reverse-tunnel login (looking for an open frps)",
     re.compile(r"\Ao.{8}\{.*?(?:privilege_key|run_id|pool_count)", re.DOTALL)),
    ("dmdt", "Binary probe starting with 'DmdT'", re.compile(r"\ADmdT")),
    ("hello-world", "'Hello, world' test string", re.compile(r"\AHello,? ?world", re.I)),
)

SIGNATURES += tuple(Signature(pid, name, (), kind="recon", manual=True)
                    for pid, name, _ in MISDIRECTED if pid not in {s.id for s in SIGNATURES})
BY_ID = {s.id: s for s in SIGNATURES}


def misdirected(value: str) -> str | None:
    """The probe a "user name" really is, or None for a plausible user name."""
    for pid, _, pattern in MISDIRECTED:
        if pattern.search(value):
            return pid
    if value and sum(1 for c in value if not c.isprintable()) * 4 > len(value):
        return "binary-probe"
    return None


SIGNATURES += (Signature("binary-probe", "Binary data where a user name was expected", (),
                         kind="recon", manual=True),
               Signature("wrong-port-other", "A protocol sent to the port of another service",
                         (), kind="recon", manual=True))
BY_ID = {s.id: s for s in SIGNATURES}

# What each well-known port expects. A listener payload in another protocol is a scanner that
# tries every protocol on every port (Modat, Driftnet and the like do), or a misconfigured tool.
EXPECTED: dict[int, frozenset[str]] = {
    p: frozenset(v) for p, v in {
        80: {"http"}, 81: {"http"}, 8000: {"http"}, 8080: {"http"}, 8888: {"http"},
        7547: {"http"}, 9200: {"http"}, 443: {"tls"}, 8443: {"tls", "http"},
        22: {"ssh"}, 2222: {"ssh"}, 3389: {"rdp"}, 445: {"smb"}, 139: {"smb"},
        1883: {"mqtt"}, 8883: {"tls"}, 6379: {"redis"}, 2375: {"http"}, 2376: {"tls", "http"},
        5555: {"adb"}, 27017: {"mongodb"}, 5432: {"postgres"}, 502: {"modbus"},
        102: {"tpkt", "s7"}, 1911: {"fox"}, 6000: {"x11"},
        44818: {"enip"}, 20000: {"dnp3"}, 5060: {"sip"},
        1521: {"tns"}, 3260: {"iscsi"},
    }.items()}
NOT_A_PROTOCOL = frozenset({"unknown", "empty", ""})


def port_mismatch(detail: dict[str, Any], port: int | None) -> str | None:
    """``protocol@port`` when a listener payload is not what its port expects."""
    protocol = str(detail.get("protocol") or "")
    expected = EXPECTED.get(port) if isinstance(port, int) else None
    if expected is None or protocol in NOT_A_PROTOCOL or protocol in expected:
        return None
    return f"{protocol}@{port}"
BY_ID = {s.id: s for s in SIGNATURES}

IAC_SEQUENCE = re.compile(r"\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].|\xff[\xf0-\xfa]",
                          re.DOTALL)


# What is left at the start when the IAC byte itself was lost on the way: WILL/WONT/DO/DONT
# and an option number (þ\x01 is DONT ECHO).
ORPHAN_NEGOTIATION = re.compile(r"\A(?:[\xfb-\xfe][\x00-\x2f])+")


ESCAPED = re.compile(r"\\x([0-9a-f]{2})|\\\\")


def restore(value: str) -> str:
    """A decoy field as the client sent it: the antenna writes non-printable bytes as \\xNN."""
    if "\\" not in value:
        return value
    raw = ESCAPED.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else "\\", value)
    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def shown(value: str) -> str:
    """A restored value made readable again (non-printable characters as \\xNN)."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 256
                   else f"\\u{ord(c):04x}" for c in value)


def strip_telnet(value: str) -> str:
    """A value without telnet negotiation (IAC sequences) and the control bytes around it."""
    value = IAC_SEQUENCE.sub("", value)
    return ORPHAN_NEGOTIATION.sub("", value).strip("\x00\r\n\t ")


# -- CISA Known Exploited Vulnerabilities ---------------------------------------------------

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
KEV_FILE = "cisa-kev.json"


class Kev:
    """The CISA catalogue of vulnerabilities known to be exploited (public domain)."""

    def __init__(self, data_dir: Path, enabled: bool = True) -> None:
        self.data_dir = data_dir
        self.enabled = enabled
        self.entries: dict[str, dict[str, str]] = {}
        self.updated: float | None = None
        self.error: str | None = None
        self.retry_at = 0.0

    def load(self, data: bytes) -> None:
        catalog = json.loads(data)
        self.entries = {
            v["cveID"]: {"name": str(v.get("vulnerabilityName", ""))[:160],
                         "added": str(v.get("dateAdded", "")),
                         "ransomware": str(v.get("knownRansomwareCampaignUse", ""))}
            for v in catalog.get("vulnerabilities", []) if isinstance(v, dict) and "cveID" in v}
        self.updated = time.time()
        self.error = None

    def get(self, cve: str) -> dict[str, str] | None:
        return self.entries.get(cve)

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return self.enabled and now >= self.retry_at and (
            self.updated is None or now - self.updated >= 86400)

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        cache = self.data_dir / KEV_FILE
        try:
            async with session.get(KEV_URL, headers={"User-Agent": "flensburg-console"},
                                   timeout=aiohttp.ClientTimeout(total=120)) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                chunks, size = [], 0
                async for chunk in resp.content.iter_chunked(1 << 16):
                    size += len(chunk)
                    if size > 32 * 1024 * 1024:
                        raise ValueError("catalogue larger than 32 MiB")
                    chunks.append(chunk)
            data = b"".join(chunks)
            self.load(data)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(data)
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            self.error = str(exc) or exc.__class__.__name__
            self.retry_at = time.time() + 3600
            if self.updated is None and cache.is_file():
                try:
                    self.load(cache.read_bytes())
                    self.updated = cache.stat().st_mtime
                    self.error = f"{exc} (using the copy from the last download)"
                except (OSError, ValueError):
                    pass

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "entries": len(self.entries), "updated": self.updated,
                "error": self.error, "license": "CISA KEV catalog, public domain"}


# -- credentials ------------------------------------------------------------------------------

MAX_CRED = 64
USER_KEYS = ("USERNAME", "USER", "LOGIN")
PASS_KEYS = ("PASSWORD", "PASS", "PASSWD")
BASIC = re.compile(r"(?im)^(?:proxy-)?authorization:\s*basic\s+([A-Za-z0-9+/=]{4,400})\s*$")
FTP_USER = re.compile(r"(?im)^USER ([^\r\n]{1,64})\r?$")
FTP_PASS = re.compile(r"(?im)^PASS ([^\r\n]{0,64})\r?$")
REDIS_AUTH = re.compile(r"(?i)\*[23]\r\n\$4\r\nAUTH\r\n(?:\$\d+\r\n([^\r\n]*)\r\n)?"
                        r"\$\d+\r\n([^\r\n]*)|^AUTH +(?:(\S+) +)?(\S+)")


def _cred_value(value: Any) -> str | None:
    """A username or password as recorded, or None when the antenna kept it back."""
    if value is None:
        return None
    text = str(value)[:MAX_CRED]
    return None if text == "[redacted]" else text


def _decoy_fields(detail: dict[str, Any]) -> dict[str, Any]:
    logdata = detail.get("logdata")
    if not isinstance(logdata, dict):
        return {}
    return {str(k).upper(): v for k, v in logdata.items()}


def decoy_login(detail: dict[str, Any]) -> list[str | None] | None:
    """[service, user, password] a decoy logged, cleaned; None when it is no login at all.

    - Telnet negotiation the client sent before typing is removed (``\\xfe\\x01root`` is ``root``).
    - An RDP "user name" is the ``mstshash`` cookie of the connection request: a hint of the
      client, not a login (see client_identity).
    - A first line that is an HTTP request, a TLS hello or other binary data is a probe for
      another service (see decoy_probe), not a login.
    - Empty fields stay empty only when the client sent them; what was not sent is None.
    """
    module = str(detail.get("module", "decoy"))
    keys = _decoy_fields(detail)
    if module == "rdp" or not keys:
        return None
    if module == "vnc":
        # VNC sends no user name, and its password only as a response to a challenge: a login
        # attempt all the same. OpenCanary names the password when it is in its short list;
        # otherwise the hub may recover it (vnc.VncCracker).
        if "VNC CLIENT RESPONSE" not in keys and "VNC PASSWORD" not in keys:
            return None
        pw = keys.get("VNC PASSWORD")
        known = isinstance(pw, str) and pw and not pw.startswith(("<", "["))
        # VNC uses only the first eight characters: a longer name would claim to know the rest.
        return ["vnc", None, shown(restore(pw))[:8] if known else None]
    user = next((keys[k] for k in USER_KEYS if k in keys), None)
    password = next((keys[k] for k in PASS_KEYS if k in keys), None)
    if user is None and password is None:
        return None
    if isinstance(user, str):
        user = restore(user)
        if misdirected(user):
            return None
        if module == "telnet":
            user = strip_telnet(user)
        if misdirected(user):
            return None
        user = shown(user)
    if isinstance(password, str):
        password = restore(password)
        if module == "telnet":
            password = strip_telnet(password)
        password = shown(password)
    if user == "" and password == "":  # nothing sent (MSSQL Windows authentication)
        return None
    return [module, _cred_value(user) if user != "" else None, _cred_value(password)]


def decoy_probe(detail: dict[str, Any]) -> str | None:
    """The probe a decoy's "user name" really was, if it was one."""
    keys = _decoy_fields(detail)
    user = next((keys[k] for k in USER_KEYS if k in keys), None)
    if not isinstance(user, str) or str(detail.get("module")) == "rdp":
        return None
    user = restore(user)
    found = misdirected(user)
    if found is None and str(detail.get("module")) == "telnet":
        found = misdirected(strip_telnet(user))
    return found


def session_probe(detail: dict[str, Any]) -> str | None:
    """The probe a shell session's "user name" really was (an HTTP CONNECT, a TLS hello)."""
    for pair in detail.get("logins") or ():
        if isinstance(pair, list) and pair:
            found = misdirected(strip_telnet(restore(str(pair[0]))))
            if found:
                return found
    return None


def client_identity(kind: str, detail: dict[str, Any]) -> list[list[str]]:
    """What a client says about itself, as [protocol, label] pairs: hints of the tool.

    - RDP: the ``mstshash`` cookie (Microsoft's client cuts it at 9 characters, so
      ``Administr`` is ``Administrator`` typed into the client) and the protocols requested.
    - MSSQL: the client library, application and host names of the login packet.
    - iSCSI: the initiator name (IQN), set by the tool or by whoever configured it.
    - Oracle: the program, host and user the client puts in its connect string.
    """
    if kind == "payload":
        if detail.get("protocol") == "iscsi" and detail.get("initiator"):
            return [["iscsi", f"initiator {str(detail['initiator'])[:120]}"]]
        if detail.get("protocol") == "tns":
            says = [f"{name} {str(detail[f'tns_{name}'])[:40]}"
                    for name in ("program", "host", "user") if detail.get(f"tns_{name}")]
            return [["oracle", " · ".join(says)]] if says else []
        return []
    if kind == "session":
        neg = detail.get("telnet_neg")
        # The telnet option negotiation (e.g. fe01 = IAC DONT ECHO) differs between bot families.
        return [["telnet", "negotiation " + " ".join(neg[:12])]] if neg else []
    if kind != "decoy":
        return []
    module = str(detail.get("module", ""))
    keys = _decoy_fields(detail)
    out: list[list[str]] = []
    if module == "rdp":
        cookie = keys.get("COOKIE", keys.get("USERNAME"))
        if isinstance(cookie, str) and cookie:
            out.append(["rdp", f"cookie {cookie[:40]}"])
        protocols = keys.get("RDP_PROTOCOLS")
        if isinstance(protocols, str) and protocols:
            out.append(["rdp", f"requests {protocols[:40]}"])
    elif module == "mssql":
        parts = [f"{name} {str(keys[key])[:40]}" for key, name in
                 (("CLTINTNAME", "library"), ("APPNAME", "app"), ("HOSTNAME", "host"))
                 if keys.get(key)]
        if parts:
            out.append(["mssql", " · ".join(parts)])
    elif module == "vnc":
        version = keys.get("VNC CLIENT VERSION")
        if isinstance(version, str) and version.strip():
            out.append(["vnc", f"version {version.strip()[:40]}"])
    return out


def credentials(kind: str, detail: dict[str, Any]) -> list[list[str | None]]:
    """[service, username, password] tried in one record; None where it was not recorded.

    Usernames and passwords are what a scanner tried against a sensor (dictionaries, default
    passwords): they are read only from records the antenna chose to keep them in
    (``capture_credentials``) and never belong to anyone the operator knows.
    """
    out: list[list[str | None]] = []
    if kind == "decoy":
        found = decoy_login(detail)
        if found is not None:
            out.append(found)
        return out
    if kind == "session":
        for pair in (detail.get("logins") or [])[-5:]:
            # An HTTP request line or a TLS hello typed where the user name goes is a probe
            # of another protocol, not a login (older antennas kept them as logins).
            if isinstance(pair, list) and len(pair) == 2 and not misdirected(
                    strip_telnet(restore(str(pair[0])))):
                out.append([str(detail.get("protocol", "telnet")), _cred_value(pair[0]),
                            _cred_value(pair[1])])
        return out
    if kind != "payload":
        return out
    protocol = str(detail.get("protocol", ""))
    data = detail.get("data_b64")
    if not isinstance(data, str):
        return out
    try:
        text = base64.b64decode(data, validate=False)[:8192].decode("latin-1")
    except (binascii.Error, ValueError):
        return out
    if protocol == "http":
        for m in BASIC.finditer(text):
            try:
                pair = base64.b64decode(m.group(1)).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                continue
            user, _, password = pair.partition(":")
            out.append(["http", user[:MAX_CRED], password[:MAX_CRED]])
    elif protocol == "redis":
        m = REDIS_AUTH.search(text)
        if m:
            user = m.group(1) or m.group(3)
            password = m.group(2) if m.group(2) is not None else m.group(4)
            out.append(["redis", _cred_value(user) if user else None, _cred_value(password)])
    else:
        user, password = FTP_USER.search(text), FTP_PASS.search(text)
        if user:
            out.append(["ftp", _cred_value(user.group(1).strip()),
                        _cred_value(password.group(1).strip()) if password else None])
    return out[:5]


# -- EPSS ---------------------------------------------------------------------------------------

EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_FILE = "epss.json"


class Epss:
    """FIRST's Exploit Prediction Scoring System for the CVEs of the known exploits: the
    estimated probability that a vulnerability is exploited in the next 30 days."""

    def __init__(self, data_dir: Path, enabled: bool = True) -> None:
        self.data_dir = data_dir
        self.enabled = enabled
        self.cves = sorted({c for s in SIGNATURES for c in s.cves})
        self.scores: dict[str, dict[str, Any]] = {}
        self.updated: float | None = None
        self.error: str | None = None
        self.retry_at = 0.0

    def load(self, data: bytes) -> None:
        doc = json.loads(data)
        scores = {}
        for row in doc.get("data") or []:
            try:
                scores[str(row["cve"])] = {"epss": round(float(row["epss"]), 5),
                                           "percentile": round(float(row["percentile"]), 4),
                                           "date": str(row.get("date") or row.get("created")
                                                       or "")[:10]}
            except (KeyError, TypeError, ValueError):
                continue
        self.scores = scores
        self.updated = time.time()
        self.error = None

    def get(self, cve: str) -> dict[str, Any] | None:
        return self.scores.get(cve)

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return self.enabled and bool(self.cves) and now >= self.retry_at and (
            self.updated is None or now - self.updated >= 86400)

    async def fetch(self, session: aiohttp.ClientSession) -> None:
        cache = self.data_dir / EPSS_FILE
        try:
            async with session.get(EPSS_URL, params={"cve": ",".join(self.cves)},
                                   headers={"User-Agent": "flensburg-console"},
                                   timeout=aiohttp.ClientTimeout(total=60)) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                data = await resp.read()
            self.load(data)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(data)
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            self.error = str(exc) or exc.__class__.__name__
            self.retry_at = time.time() + 3600
            if self.updated is None and cache.is_file():
                try:
                    self.load(cache.read_bytes())
                    self.updated = cache.stat().st_mtime
                    self.error = f"{exc} (using the copy from the last download)"
                except (OSError, ValueError):
                    pass

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "cves": len(self.scores), "updated": self.updated,
                "error": self.error, "license": "EPSS by FIRST, published openly"}


# Credentials a Mirai-style wordlist tries, and the device family each one belongs to, so the
# card can say what a campaign is hunting. Keyed on the password (where it is distinctive) or on
# the user/password pair. Not exhaustive; it names the families that appear in the wild.
_DEVICE_BY_PASSWORD = {
    "xc3511": "XiongMai DVR / IP camera", "vizxv": "Dahua DVR", "7ujMko0vizxv": "Dahua DVR",
    "7ujMko0admin": "Dahua DVR", "gpon": "GPON fibre ONT", "chtngpon": "GPON fibre ONT (CHT)",
    "hg2x0": "Huawei HG router", "GM8182": "GM8182 IP camera", "hi3518": "HiSilicon DVR",
    "jvbzd": "HiSilicon DVR", "cat1029": "HiSilicon DVR", "ttcn@77CN": "operator CPE",
    "Cuc@YHfw": "operator CPE", "1001chin": "Zhone / DSL modem", "zlxx.": "Zyxel device",
    "zlxx": "Zyxel device", "friend": "unknown IoT (Mirai list)",
}
_DEVICE_BY_USER = {
    "e8telnet": "ZTE / China Telecom E8 modem", "8ehomeasb": "China Telecom E8 modem",
    "draytek": "DrayTek router", "ruijie": "Ruijie network gear", "cht": "GPON fibre ONT (CHT)",
    "yhtcAdmin": "operator CPE", "CUAdmin": "China Unicom CPE", "telnetadmin": "operator CPE",
    "mother": "unknown IoT (Mirai list)", "Manager": "unknown IoT (Mirai list)",
}


def device_families(creds: Any) -> list[str]:
    """The device families a source's tried credentials point at (GPON, DrayTek, XiongMai DVR…),
    most-tried first, from [user, password] pairs."""
    from collections import Counter
    hits: Counter = Counter()
    for pair in creds or ():
        user = str(pair[0]) if len(pair) > 0 else ""
        password = str(pair[1]) if len(pair) > 1 else ""
        fam = _DEVICE_BY_PASSWORD.get(password) or _DEVICE_BY_USER.get(user)
        if fam:
            hits[fam] += 1
    return [fam for fam, _ in hits.most_common(8)]
