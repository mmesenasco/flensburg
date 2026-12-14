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

    def matches(self, path: str, text: str, port: int | None) -> bool:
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
    Signature("env-hunt", "Looking for leaked secrets (.env, .git, config files)", (),
              path=_p(r"/\.env\b|/\.git/|/\.aws/|/config\.json|/\.DS_Store|/wp-config\.php"),
              kind="recon"),
    Signature("phpmyadmin", "Looking for phpMyAdmin", (),
              path=_p(r"/(?:phpmyadmin|pma|myadmin|phpMyAdmin)[/\b]"), kind="recon"),
    Signature("wordpress", "Looking for WordPress logins and plugins", (),
              path=_p(r"/wp-login\.php|/xmlrpc\.php|/wp-content/plugins/"), kind="recon"),
    Signature("boaform", "OptiLink / Boa router login form", (),
              path=_p(r"/boaform/admin/formLogin"), kind="recon"),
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


BY_ID = {s.id: s for s in SIGNATURES}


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


def credentials(kind: str, detail: dict[str, Any]) -> list[list[str | None]]:
    """[service, username, password] tried in one record; None where it was not recorded.

    Usernames and passwords are what a scanner tried against a sensor (dictionaries, default
    passwords): they are read only from records the antenna chose to keep them in
    (``capture_credentials``) and never belong to anyone the operator knows.
    """
    out: list[list[str | None]] = []
    if kind == "decoy":
        logdata = detail.get("logdata")
        if isinstance(logdata, dict):
            keys = {str(k).upper(): v for k, v in logdata.items()}
            user = next((keys[k] for k in USER_KEYS if k in keys), None)
            password = next((keys[k] for k in PASS_KEYS if k in keys), None)
            if user is not None or password is not None:
                out.append([str(detail.get("module", "decoy")), _cred_value(user),
                            _cred_value(password)])
        return out
    if kind == "session":
        for pair in (detail.get("logins") or [])[-5:]:
            if isinstance(pair, list) and len(pair) == 2:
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
