"""Reading the first bytes clients send: what protocol, and what it says.

Each dissector takes the bytes a listener recorded and returns a short list of named fields
and, where the protocol allows, a hint. Nothing is sent back to anyone; parsing stops at the
first thing that does not fit, so a truncated or hostile payload only gives fewer fields.

The TLS part computes the JA4 fingerprint of the ClientHello, following FoxIO's published
JA4 specification (JA4 TLS client fingerprinting, BSD 3-Clause, Copyright (c) FoxIO). Only
JA4 is implemented; the rest of the JA4+ family is under a different licence and is not used.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import struct
from collections.abc import Callable
from typing import Any

MAX_FIELD = 200

TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3",
                0x0002: "s2"}
TLS_NAMES = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0",
             0x0300: "SSL 3.0"}
SMB2_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2",
                 0x0311: "3.1.1", 0x02FF: "2.x (wildcard)"}
RDP_PROTOCOLS = {1: "TLS", 2: "CredSSP", 4: "RDSTLS", 8: "CredSSP early user auth",
                 0x10: "RDS AAD", 0x20: "RDS"}


def _cut(value: Any) -> str:
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    text = "".join(ch if ch.isprintable() else "·" for ch in text)
    return text[:MAX_FIELD]


def is_grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


class Short(Exception):
    """The payload ended before the structure did."""


class Reader:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else min(end, len(data))

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise Short
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u24(self) -> int:
        b = self.take(3)
        return b[0] << 16 | b[1] << 8 | b[2]

    def sub(self, n: int) -> Reader:
        start = self.pos
        self.take(n)
        return Reader(self.data, start, start + n)

    def left(self) -> int:
        return self.end - self.pos


# -- TLS ------------------------------------------------------------------------------------------

def client_hello(data: bytes) -> dict[str, Any] | None:
    """The parts of a TLS ClientHello that JA4 and a reader care about."""
    if len(data) < 6 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
        return None
    try:
        r = Reader(data, 5)
        r.u8()  # handshake type: ClientHello
        body = r.sub(min(r.u24(), r.left()))
        legacy_version = body.u16()
        body.take(32)  # random
        body.take(body.u8())  # session id
        ciphers_raw = body.sub(body.u16())
        ciphers = []
        while ciphers_raw.left() >= 2:
            ciphers.append(ciphers_raw.u16())
        body.take(body.u8())  # compression methods
        extensions: list[int] = []
        sni = None
        alpn: list[bytes] = []
        versions: list[int] = []
        sigalgs: list[int] = []
        groups: list[int] = []
        if body.left() >= 2:
            ext_block = body.sub(min(body.u16(), body.left()))
            while ext_block.left() >= 4:
                ext_type = ext_block.u16()
                ext = ext_block.sub(min(ext_block.u16(), ext_block.left()))
                extensions.append(ext_type)
                if ext_type == 0x0000 and ext.left() >= 5:
                    ext.u16()
                    if ext.u8() == 0:
                        sni = _cut(ext.take(min(ext.u16(), ext.left())))
                elif ext_type == 0x0010 and ext.left() >= 2:
                    names = ext.sub(min(ext.u16(), ext.left()))
                    while names.left() >= 1:
                        alpn.append(names.take(min(names.u8(), names.left())))
                elif ext_type == 0x002B and ext.left() >= 1:
                    vs = ext.sub(min(ext.u8(), ext.left()))
                    while vs.left() >= 2:
                        versions.append(vs.u16())
                elif ext_type == 0x000D and ext.left() >= 2:
                    algs = ext.sub(min(ext.u16(), ext.left()))
                    while algs.left() >= 2:
                        sigalgs.append(algs.u16())
                elif ext_type == 0x000A and ext.left() >= 2:
                    gs = ext.sub(min(ext.u16(), ext.left()))
                    while gs.left() >= 2:
                        groups.append(gs.u16())
    except Short:
        return None
    return {"legacy_version": legacy_version, "ciphers": ciphers, "extensions": extensions,
            "sni": sni, "alpn": alpn, "versions": versions, "sigalgs": sigalgs,
            "groups": groups}


def _alpn_chars(first: bytes) -> str:
    if not first:
        return "00"
    a, b = first[0], first[-1]

    def alnum(c: int) -> bool:
        return 0x30 <= c <= 0x39 or 0x41 <= c <= 0x5A or 0x61 <= c <= 0x7A
    if alnum(a) and alnum(b):
        return chr(a) + chr(b)
    hexed = first.hex()
    return hexed[0] + hexed[-1]


def _hash12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja4(hello: dict[str, Any]) -> str:
    ciphers = [c for c in hello["ciphers"] if not is_grease(c)]
    extensions = [e for e in hello["extensions"] if not is_grease(e)]
    versions = [v for v in hello["versions"] if not is_grease(v)]
    version = max(versions) if versions else hello["legacy_version"]
    a = ("t" + TLS_VERSIONS.get(version, "00") + ("d" if 0x0000 in extensions else "i")
         + f"{min(len(ciphers), 99):02d}" + f"{min(len(extensions), 99):02d}"
         + _alpn_chars(hello["alpn"][0] if hello["alpn"] else b""))
    b = _hash12(",".join(f"{c:04x}" for c in sorted(ciphers))) if ciphers else "0" * 12
    ext_list = ",".join(f"{e:04x}" for e in sorted(extensions) if e not in (0x0000, 0x0010))
    sigalgs = [s for s in hello["sigalgs"] if not is_grease(s)]
    c_text = ext_list + ("_" + ",".join(f"{s:04x}" for s in sigalgs) if sigalgs else "")
    c = _hash12(c_text) if extensions else "0" * 12
    return f"{a}_{b}_{c}"


# JA4 fingerprints of common libraries and languages, from the FoxIO JA4 database (BSD-3) and
# our own traffic: they say "a Go/curl/Python program", not which one, so they must not link
# sources to each other the way a rare fingerprint does. The "_" part (the ALPN and version
# prefix) is dropped so a fingerprint matches whatever ports and SNIs it is seen with.
COMMON_JA4 = frozenset({
    "t13d190900",  # Go crypto/tls default
    "t13d1715h1",  # curl / OpenSSL
    "t13d1516h2",  # Python requests / urllib3
    "t13d1517h2",  # Python aiohttp
    "t12d190800",  # older Go
    "q13d0312h3",  # generic QUIC
})


def ja4_is_common(fp: str) -> bool:
    return fp[:10] in COMMON_JA4


def _tls(data: bytes) -> dict[str, Any] | None:
    hello = client_hello(data)
    if hello is None:
        return None
    versions = [v for v in hello["versions"] if not is_grease(v)]
    best = max(versions) if versions else hello["legacy_version"]
    fields = [["version", TLS_NAMES.get(best, f"0x{best:04x}")],
              ["server name (SNI)", hello["sni"] or "none: asked for an address, not a name"],
              ["ALPN", ", ".join(_cut(a) for a in hello["alpn"]) or "none"],
              ["cipher suites", str(len([c for c in hello["ciphers"] if not is_grease(c)]))],
              ["extensions", str(len([e for e in hello["extensions"] if not is_grease(e)]))]]
    fp = ja4(hello)
    hint = None
    if not hello["sni"]:
        hint = ("No server name: the client connected to the address itself, as scanners "
                "do; a browser always sends one.")
    if best < 0x0303:
        hint = "Only TLS 1.1 or older: an old library or an old tool."
    out = {"protocol": "TLS ClientHello", "fields": fields, "hint": hint, "ja4": fp}
    if ja4_is_common(fp):
        out["ja4_common"] = True
    return out


# -- RDP ------------------------------------------------------------------------------------------

def _rdp(data: bytes) -> dict[str, Any] | None:
    # TPKT (03 00 len) + X.224 Connection Request (code 0xE0)
    if len(data) < 11 or data[0] != 0x03 or data[1] != 0x00 or data[5] & 0xF0 != 0xE0:
        return None
    rest = data[11:]
    if rest[:1] in (b"\xc0", b"\xc1", b"\xc2"):
        return None  # names ISO ends (TSAPs): S7 or another ISO-on-TCP protocol, not RDP
    fields = []
    hint = None
    user = None
    if rest.startswith(b"Cookie: mstshash="):
        end = rest.find(b"\r\n")
        user = _cut(rest[17:end if end > 0 else 17 + 64])
        fields.append(["user (mstshash)", user or "(empty)"])
        rest = rest[end + 2:] if end > 0 else b""
        hint = ("The client sent a user name in the cookie: what it is about to try to log in as."
                if user else "An empty cookie: a scanner filling in the form, not a login.")
    elif rest.startswith(b"Cookie: msts="):
        fields.append(["routing token", _cut(rest[13:rest.find(b"\r\n")])])
    if len(rest) >= 8 and rest[0] == 0x01:  # RDP_NEG_REQ
        flags = struct.unpack("<I", rest[4:8])[0]
        asked = [name for bit, name in RDP_PROTOCOLS.items() if flags & bit] or ["standard RDP"]
        fields.append(["security asked", ", ".join(asked)])
        if flags == 0:
            hint = (hint or "") + (" " if hint else "") + (
                "Only the old standard RDP security: typical of scanners and old tools.")
    return {"protocol": "RDP connection request", "fields": fields or [["cookie", "none"]],
            "hint": hint, "cookie": user}


# -- SMB ------------------------------------------------------------------------------------------

def _smb(data: bytes) -> dict[str, Any] | None:
    if len(data) < 8 or data[0] != 0x00:
        return None
    body = data[4:]
    if body.startswith(b"\xffSMB") and len(body) > 36 and body[4] == 0x72:
        # SMB1 negotiate: word count, words, byte count, then 0x02-prefixed dialect strings
        try:
            r = Reader(body, 32)
            r.take(r.u8() * 2)
            raw = r.take(min(struct.unpack("<H", r.take(2))[0], r.left()))
        except Short:
            return None
        dialects = [_cut(d) for d in raw.split(b"\x02") if d.strip(b"\x00")]
        dialects = [d.rstrip("·") for d in dialects]
        only_smb1 = not any(d.startswith("SMB 2") for d in dialects)
        return {"protocol": "SMB1 negotiate", "fields": [["dialects", ", ".join(dialects)]],
                "hint": ("SMB1 only: an old client, or a worm or tool of the EternalBlue era "
                         "(WannaCry, NotPetya) checking for SMB1.") if only_smb1 else
                "Offers SMB1 and SMB2: a client that still falls back to SMB1."}
    if body.startswith(b"\xfeSMB") and len(body) >= 64 + 36 and body[12] == 0x00:
        try:
            r = Reader(body, 64)
            r.u16()  # structure size
            count = struct.unpack("<H", r.take(2))[0]
            r.take(32)
            dialects = [struct.unpack("<H", r.take(2))[0] for _ in range(min(count, 16))]
        except Short:
            return None
        names = [SMB2_DIALECTS.get(d, f"0x{d:04x}") for d in dialects]
        return {"protocol": "SMB2 negotiate", "fields": [["dialects", ", ".join(names)]],
                "hint": None if 0x0311 in dialects else
                "No SMB 3.1.1: an older client or library."}
    return None


# -- MQTT -----------------------------------------------------------------------------------------

def _mqtt(data: bytes) -> dict[str, Any] | None:
    if len(data) < 12 or data[0] != 0x10:
        return None
    try:
        r = Reader(data, 1)
        for _ in range(4):  # remaining length, variable byte integer
            if not r.u8() & 0x80:
                break
        name = r.take(r.u16())
        if name not in (b"MQTT", b"MQIsdp"):
            return None
        level = r.u8()
        flags = r.u8()
        r.u16()  # keep alive
        if level == 5:
            r.take(_varint(r))
        client_id = _cut(r.take(r.u16()))
        fields = [["version", {3: "3.1", 4: "3.1.1", 5: "5.0"}.get(level, str(level))],
                  ["client id", client_id or "(empty)"]]
        user = password = None
        if flags & 0x04:  # will
            if level == 5:
                r.take(_varint(r))
            fields.append(["will topic", _cut(r.take(r.u16()))])
            r.take(r.u16())
        if flags & 0x80:
            user = _cut(r.take(r.u16()))
            fields.append(["user", user])
        if flags & 0x40:
            password = _cut(r.take(r.u16()))
            fields.append(["password", password])
    except Short:
        if "fields" not in locals():
            return None
    return {"protocol": "MQTT CONNECT", "fields": fields, "user": user, "password": password,
            "hint": None if client_id else
            "Empty client id: brokers make one up; tools that only probe often send none."}


def _varint(r: Reader) -> int:
    value, shift = 0, 0
    for _ in range(4):
        b = r.u8()
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    return value


# -- Redis ----------------------------------------------------------------------------------------

REDIS_ATTACK = {"SLAVEOF", "REPLICAOF", "MODULE", "CONFIG", "EVAL", "SCRIPT", "FLUSHALL",
                "SAVE", "BGSAVE"}


def _redis(data: bytes) -> dict[str, Any] | None:
    if not data or data[:1] not in (b"*",) and data[:4].upper() not in (b"INFO", b"PING",
                                                                         b"AUTH", b"CONF"):
        return None
    commands: list[str] = []
    text = data.decode("latin-1")
    if data[:1] == b"*":
        parts = text.split("\r\n")
        i = 0
        while i < len(parts) and len(commands) < 20:
            if parts[i].startswith("*"):
                args = []
                try:
                    n = int(parts[i][1:])
                except ValueError:
                    break
                i += 1
                for _ in range(min(n, 4)):
                    if i + 1 < len(parts) and parts[i].startswith("$"):
                        args.append(parts[i + 1])
                        i += 2
                if args:
                    commands.append(" ".join(_cut(a)[:60] for a in args))
                continue
            i += 1
    else:
        commands = [_cut(line)[:80] for line in text.splitlines() if line.strip()][:20]
    if not commands:
        return None
    verbs = {c.split(" ")[0].upper() for c in commands}
    hint = None
    if verbs & {"SLAVEOF", "REPLICAOF"} or "MODULE" in verbs:
        hint = ("Replication attack: makes the server copy a module from the attacker and "
                "load it, to run commands.")
    elif "CONFIG" in verbs and any("dir" in c.lower() or "dbfilename" in c.lower()
                                   for c in commands):
        hint = ("Rewrites where Redis saves its data: the classic trick to drop a cron job, "
                "an SSH key or a web shell on the host.")
    elif verbs <= {"INFO", "PING", "COMMAND", "CLIENT", "QUIT"}:
        hint = "Only looks: version and settings, as scanners do."
    return {"protocol": "Redis commands", "fields": [["commands", " | ".join(commands)]],
            "hint": hint, "attack": bool(verbs & REDIS_ATTACK)}


# -- Docker API -----------------------------------------------------------------------------------

DOCKER_PORTS = (2375, 2376)


def _docker(data: bytes, port: int | None = None) -> dict[str, Any] | None:
    head, _, body = data.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0].decode("latin-1")
    if "/containers/" not in first and "/images/" not in first and not (
            port in DOCKER_PORTS and any(p in first for p in ("/version", "/info", "/_ping"))):
        return None
    fields = [["request", _cut(first)]]
    hint = "Only looks: version or information." if any(
        p in first for p in ("/version", "/info", "/_ping")) else None
    try:
        doc = json.loads(body.decode("utf-8", "replace")) if body.strip() else None
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        for key in ("Image", "Cmd", "Entrypoint"):
            if doc.get(key):
                fields.append([key.lower(), _cut(json.dumps(doc[key]))])
        host = doc.get("HostConfig") or {}
        if isinstance(host, dict):
            if host.get("Privileged"):
                fields.append(["privileged", "yes"])
            if host.get("Binds"):
                fields.append(["mounts", _cut(", ".join(map(str, host["Binds"])))])
            if host.get("Privileged") or any(str(b).startswith("/:") for b in
                                             host.get("Binds") or []):
                hint = ("Asks for a privileged container or the host's root filesystem: an "
                        "escape to the host, usually to install a miner.")
        if hint is None and doc.get("Image"):
            hint = "Creates a container: usually a cryptocurrency miner."
    return {"protocol": "Docker Engine API", "fields": fields, "hint": hint}


# -- SSH client -----------------------------------------------------------------------------------

def _ssh(data: bytes) -> dict[str, Any] | None:
    if not data.startswith(b"SSH-"):
        return None
    line, _, rest = data.partition(b"\n")
    line = line.rstrip(b"\r")
    out: dict[str, Any] = {
        "protocol": "SSH client", "fields": [["version", _cut(line)]],
        "ident": _cut(line)[:80],
        "hint": "The software name after the version usually tells the library or tool "
                "(Go, libssh, paramiko, OpenSSH...)."}
    kex = ssh_kexinit(rest)
    if kex is not None:
        out["hassh"] = kex["hassh"]
        out["fields"] += [["HASSH", kex["hassh"]], ["key exchange", kex["kex"][:120]],
                          ["ciphers", kex["enc"][:120]], ["MACs", kex["mac"][:120]]]
        out["hint"] += (" HASSH fingerprints the key-exchange offer, which changes less than "
                        "the version line.")
    return out


def ssh_kexinit(data: bytes) -> dict[str, str] | None:
    """The client's algorithm lists from its first SSH packet (KEXINIT), and its HASSH: the
    MD5 of key exchange;ciphers;MACs;compression, client to server."""
    if len(data) < 6 + 17:
        return None
    length = struct.unpack(">I", data[:4])[0]
    if not 16 <= length <= 35000 or data[5] != 20:  # SSH_MSG_KEXINIT
        return None
    pos = 6 + 16
    lists = []
    for _ in range(8):
        if pos + 4 > len(data):
            return None
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        if n > 4096 or pos + n > len(data):
            return None
        lists.append(data[pos:pos + n].decode("ascii", "replace"))
        pos += n
    kex, _hostkey, enc, _enc_sc, mac, _mac_sc, comp, _comp_sc = lists
    text = f"{kex};{enc};{mac};{comp}"
    return {"hassh": hashlib.md5(text.encode(), usedforsecurity=False).hexdigest(),
            "kex": kex, "enc": enc, "mac": mac}


DISSECTORS: list[tuple[str, Callable[..., dict[str, Any] | None]]] = [
    ("tls", _tls), ("rdp", _rdp), ("smb", _smb), ("mqtt", _mqtt), ("ssh", _ssh),
    ("docker", _docker), ("redis", _redis),
]


def payload_bytes(detail: dict[str, Any]) -> bytes | None:
    data = detail.get("data_b64")  # TCP
    if not isinstance(data, str):
        data = detail.get("bytes_b64")  # UDP
    if not isinstance(data, str):
        return None
    try:
        return base64.b64decode(data, validate=False)[:16384]
    except (binascii.Error, ValueError):
        return None


def dissect(detail: dict[str, Any], port: int | None = None) -> dict[str, Any] | None:
    """The first dissector that recognises the payload, or None."""
    data = payload_bytes(detail)
    if not data:
        return None
    for name, fn in DISSECTORS:
        try:
            out = fn(data, port) if name == "docker" else fn(data)
        except (Short, ValueError, IndexError, struct.error, UnicodeDecodeError):
            out = None
        if out is not None:
            return {"id": name, **out}
    return None


# -- what the TCP header says ---------------------------------------------------------------------

INITIAL_TTLS = (32, 64, 128, 255)


def hops(ttl: Any) -> tuple[int, int] | None:
    """(initial TTL, hops travelled) for a TTL seen at the antenna."""
    if not isinstance(ttl, int) or not 0 < ttl <= 255:
        return None
    initial = next(t for t in INITIAL_TTLS if ttl <= t)
    return initial, initial - ttl


def source_port_habit(ports: list[int], kernel: bool = False) -> dict[str, Any] | None:
    """How a source picks its source ports, from the SYNs it sent (in order). ``kernel`` says
    these came from complete connections the operating system opened, not a packet-crafting
    scanner, so ports spread over the whole range point at a NAT in front, not at zmap."""
    if len(ports) < 5:
        return None
    distinct = set(ports)
    steps = [b - a for a, b in zip(ports, ports[1:], strict=False)]
    up = sum(1 for d in steps if 0 < d <= 8)
    low, high = min(ports), max(ports)
    if len(distinct) == 1:
        return {"habit": "fixed", "text": f"Always source port {ports[0]}: a scanner that "
                "writes its own packets with one port for the whole run, as masscan does."}
    if len(distinct) <= 3 and len(ports) >= 10:
        return {"habit": "few", "text": f"Only {len(distinct)} source ports for {len(ports)} "
                "SYNs: a scanner reusing its ports on purpose."}
    if up >= 0.7 * len(steps) and not kernel:
        return {"habit": "counted", "text": "Source ports going up one after another on SYNs the "
                "scanner writes itself: it counts its ports to match the answers."}
    if up >= 0.7 * len(steps):
        return {"habit": "sequential", "text": "Source ports going up one after another: an "
                "operating system handing out ports to a program that opens connections "
                "in a loop, rather than a packet-crafting scanner."}
    if low >= 32768 and high <= 60999:
        return {"habit": "linux", "text": "Random ports inside 32768–60999, the range Linux "
                "uses: connections opened through the system."}
    if low >= 49152:
        return {"habit": "high", "text": "Random ports inside 49152–65535: the range Windows "
                "and BSD use by default, but also what a NAT or load balancer in front of a "
                "Linux host produces, so this is not proof the source runs Windows."}
    if low < 10000 and high > 60000:
        if kernel:
            return {"habit": "nat", "text": "Ports spread over the whole range on complete "
                    "connections the system opened: most likely a NAT or carrier-grade NAT in "
                    "front rewriting the source port, not the source's own stack."}
        return {"habit": "random", "text": "Ports spread over the whole range: chosen by the "
                "scanner itself, as zmap and similar tools do."}
    if kernel and high <= 5000:
        return {"habit": "old-system", "text": f"Ports between {low} and {high}: the low range "
                "that old systems use, such as Windows XP and Linux on devices with little "
                "memory."}
    if kernel:
        block = " So narrow a block is what a carrier's NAT sets aside for each customer." \
            if high - low < 4096 else ""
        return {"habit": "unusual-range", "text": f"Ports between {low} and {high}: not the "
                "range any common system uses by itself, so most likely a NAT in front rewrites "
                f"them.{block}"}
    return None
