"""Best-effort recognition of what a client sent first.

Everything here works on untrusted bytes: lengths are checked before use, nothing is decoded
beyond what is needed, and every extracted string is truncated. The result is a guess, meant to
help a person read the record, not a protocol parser.
"""

from __future__ import annotations

import re
import struct
from typing import Any

FIELD_MAX = 256
TEXT_MAX = 256
HEADER_NAMES_MAX = 32
HEADER_NAME_MAX = 40

_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ",
                 b"PATCH ", b"TRACE ", b"PROPFIND ")
_SIP_METHODS = (b"OPTIONS sip:", b"REGISTER sip:", b"INVITE sip:", b"SIP/2.0")
_SECRET_HEADERS = re.compile(rb"(?im)^((?:proxy-)?authorization|cookie)[ \t]*:[^\r\n]*")


def printable(data: bytes, limit: int = TEXT_MAX) -> str:
    """Readable form of ``data``: printable ASCII as is, everything else as ``\\xNN``."""
    out = []
    for byte in data[:limit]:
        if byte in (0x0A, 0x0D, 0x09) or 0x20 <= byte < 0x7F:
            out.append(chr(byte) if byte != 0x5C else "\\\\")
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def _cut(value: bytes) -> str:
    return printable(value, FIELD_MAX)


def _http(data: bytes) -> dict[str, Any]:
    head = data.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    request = lines[0].split(b" ")
    info: dict[str, Any] = {"method": _cut(request[0])}
    if len(request) > 1:
        info["path"] = _cut(request[1])
    if len(request) > 2:
        info["version"] = _cut(request[2])
    names: list[str] = []
    for line in lines[1:40]:
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        if len(names) < HEADER_NAMES_MAX:
            # Header names in the order and case the client sent them: a fingerprint of the
            # HTTP library or tool, often more telling than the user agent it claims.
            names.append(printable(name.strip(), HEADER_NAME_MAX))
        key = name.strip().lower()
        if key == b"host":
            info["host"] = _cut(value.strip())
        elif key == b"user-agent":
            info["user_agent"] = _cut(value.strip())
    if names:
        info["headers"] = names
    return info


def _tls(data: bytes) -> dict[str, Any]:
    """Version and SNI from a TLS ClientHello, if they can be read safely."""
    info: dict[str, Any] = {}
    try:
        if len(data) < 9 or data[5] != 0x01:  # handshake type: ClientHello
            return info
        info["record_version"] = f"{data[1]}.{data[2]}"
        pos = 9 + 2 + 32  # header, client version, random
        sid_len = data[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        comp_len = data[pos]
        pos += 1 + comp_len
        ext_total = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
            body = data[pos + 4:pos + 4 + ext_len]
            if ext_type == 0 and len(body) >= 5 and body[2] == 0:  # server_name, host_name
                name_len = struct.unpack("!H", body[3:5])[0]
                info["sni"] = _cut(body[5:5 + name_len])
            elif ext_type == 16 and len(body) >= 3:  # ALPN
                first_len = body[2]
                info["alpn"] = _cut(body[3:3 + first_len])
            pos += 4 + ext_len
    except (IndexError, struct.error):
        pass
    return info


def _mqtt_password_offset(data: bytes) -> int | None:
    """Where to cut an MQTT CONNECT that carries a username or password, or None.

    The cut keeps the fixed header and the variable header (protocol name, level, flags, keep
    alive) and drops the payload, where client id, will, username and password live.
    """
    try:
        pos, shift = 1, 0
        while True:  # "remaining length": up to four 7-bit groups
            byte = data[pos]
            pos += 1
            if not byte & 0x80:
                break
            shift += 1
            if shift > 3:
                return 1
        name_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + name_len
        flags = data[pos + 1]  # after the protocol level
        if not flags & 0xC0:
            return None
        return pos + 4  # level, flags, keep alive
    except (IndexError, struct.error):
        return 1  # unreadable: keep only the first byte


def redact(protocol: str, data: bytes) -> tuple[bytes, bool]:
    """Remove credentials a client may have sent. Returns the data and whether it changed."""
    if protocol == "http":
        cleaned = _SECRET_HEADERS.sub(lambda m: m.group(1) + b": [redacted]", data)
        return cleaned, cleaned != data
    if protocol == "redis":
        cleaned = re.sub(rb"(?i)(AUTH)(\r\n\$\d+\r\n|\s+)[^\r\n]*(\r\n\$\d+\r\n[^\r\n]*)?",
                         rb"\1 [redacted]", data)
        return cleaned, cleaned != data
    if protocol == "mqtt":
        offset = _mqtt_password_offset(data)
        if offset is not None and offset < len(data):
            return data[:offset], True
    return data, False


_TNS_FIELDS = re.compile(rb"\((COMMAND|SERVICE_NAME|SID|PROGRAM|HOST|USER)=([^()]{1,128})\)", re.I)
_FOX_FIELDS = {b"app.name": "fox_app", b"app.version": "fox_app_version",
               b"brandId": "fox_brand", b"hostName": "fox_host", b"vm.version": "fox_vm",
               b"os.name": "fox_os"}
_ISCSI_FIELDS = {b"InitiatorName": "initiator", b"SessionType": "session_type",
                 b"TargetName": "target"}


def _tns(data: bytes) -> dict[str, Any] | None:
    """An Oracle TNS CONNECT packet: length, checksum 0, type 1, then the connect string."""
    if len(data) < 8 or data[2:4] != b"\x00\x00" or data[4] != 0x01:
        return None
    if b"(DESCRIPTION=" not in data and b"(CONNECT_DATA=" not in data and not (
            len(data) >= 34 and struct.unpack("!H", data[:2])[0] == len(data)):
        return None
    info: dict[str, Any] = {"message": "connect"}
    # The address part comes first and names the server; what the client says about itself (CID)
    # and what it asks for sit in CONNECT_DATA.
    start = max(0, data.find(b"(CONNECT_DATA="))
    for name, value in _TNS_FIELDS.findall(data[start:]):
        info.setdefault("tns_" + name.decode("ascii").lower(), _cut(value))
    return info


def _fox(data: bytes) -> dict[str, Any] | None:
    """A Niagara Fox hello (building automation): text lines of ``name=type:value``."""
    if not data.startswith(b"fox a "):
        return None
    info: dict[str, Any] = {"message": "hello"}
    for name, value in re.findall(rb"(?m)^([\w.]{1,40})=\w:([^\r\n]{0,200})", data):
        key = _FOX_FIELDS.get(name)
        if key:
            info.setdefault(key, _cut(value))
    return info


def _s7(data: bytes) -> dict[str, Any] | None:
    """An ISO-on-TCP connection request that names its two ends (TSAPs), as S7 clients send to
    Siemens controllers. RDP uses the same request, but with a cookie or a security request."""
    if len(data) < 11 or data[:2] != b"\x03\x00" or data[5] & 0xF0 != 0xE0:
        return None
    info: dict[str, Any] = {"message": "connection request"}
    pos, end = 11, min(len(data), 5 + data[4])
    while pos + 2 <= end:
        code, size = data[pos], data[pos + 1]
        value = data[pos + 2:pos + 2 + size]
        if code in (0xC1, 0xC2):
            info["src_tsap" if code == 0xC1 else "dst_tsap"] = value[:16].hex()
        elif code != 0xC0:  # TPDU size
            return None
        pos += 2 + size
    return info if "dst_tsap" in info else None


def _iscsi(data: bytes) -> dict[str, Any] | None:
    """An iSCSI Login Request: opcode 3, a 48-byte header, then key=value pairs."""
    if data[0] & 0x3F != 0x03 or not (b"InitiatorName=" in data or b"SessionType=" in data):
        return None
    info: dict[str, Any] = {"message": "login"}
    for pair in data[48:].split(b"\x00"):
        key, eq, value = pair.partition(b"=")
        if eq and key in _ISCSI_FIELDS:
            info.setdefault(_ISCSI_FIELDS[key], _cut(value))
    return info


def classify(data: bytes, port: int | None = None) -> tuple[str, dict[str, Any]]:
    """Guess the protocol of the first bytes a client sent, and pick out a few fields."""
    if not data:
        return "empty", {}
    if data[:1] == b"\x16" and data[1:2] == b"\x03":
        return "tls", _tls(data)
    if data[1:2] == b"\x16" and data[2:3] == b"\x03":
        # A TLS ClientHello with one stray byte in front (seen from multiplexing probes): read
        # it as TLS and flag the anomaly instead of calling it unknown.
        return "tls", {**_tls(data[1:]), "leading_byte": data[0]}
    if data.startswith(_SIP_METHODS):
        return "sip", {"request": _cut(data.split(b"\r\n", 1)[0])}
    if data.startswith(_HTTP_METHODS):
        return "http", _http(data)
    if data.startswith(b"SSH-"):
        return "ssh", {"banner": _cut(data.split(b"\r\n", 1)[0])}
    if len(data) >= 8 and data[0] == 0x00 and data[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "smb", {"dialect": "smb1" if data[4] == 0xFF else "smb2"}
    if data.startswith(b"CNXN"):
        return "adb", {}
    if (fox := _fox(data)) is not None:
        return "fox", fox
    if (s7 := _s7(data)) is not None:
        return "s7", s7
    if data[:6] in (b"l\x00\x0b\x00\x00\x00", b"B\x00\x00\x0b\x00\x00"):
        return "x11", {}  # connection setup: byte order, protocol 11.0
    if data[:2] == b"\x06\x00" and len(data) >= 4 and data[3] in (0x06, 0x07):
        return "ipmi", {"message": "ping" if data[3] == 0x06 else "session"}  # RMCP: ASF, IPMI
    if (iscsi := _iscsi(data)) is not None:
        return "iscsi", iscsi
    if (tns := _tns(data)) is not None:
        return "tns", tns
    if data[:1] == b"\x03" and data[1:2] == b"\x00" and len(data) >= 7:
        if b"mstshash" in data or b"Cookie:" in data or port == 3389:
            return "rdp", {}
        return "tpkt", {}  # S7comm and other ISO-on-TCP
    if data[:2] == b"\x05\x64":
        return "dnp3", {}
    if data[:1] == b"\x05" and len(data) >= 2 and 1 <= data[1] <= 16 and len(data) >= 2 + data[1]:
        return "socks", {"version": 5}  # SOCKS5 greeting: 05, method count, methods
    if data[:1] == b"\x04" and data[1:2] in (b"\x01", b"\x02") and len(data) >= 8:
        return "socks", {"version": 4}  # SOCKS4 CONNECT/BIND: 04, command, port, ip
    if data[:1] == b"\x12" and data[1:2] in (b"\x00", b"\x01", b"\x02") and len(data) >= 8:
        return "mssql", {"message": "prelogin"}  # TDS packet: type 0x12 (pre-login), status
    if data[:1] == b"\x30" and len(data) >= 6 and data[2] == 0x02 and data[3] == 0x01 \
            and data[5] == 0x60:
        return "ldap", {"message": "bind"}  # SEQUENCE, messageID, [APPLICATION 0] BindRequest
    if data[:1] == b"o" and len(data) > 9 and data[9:10] == b"{" and (
            b'"privilege_key"' in data or b'"run_id"' in data or b'"pool_count"' in data):
        return "frp", {"message": "login"}  # frp control login: 'o', 8-byte length, JSON
    if data[:1] == b"*" and b"\r\n$" in data[:16] or data[:5].upper() in (b"PING\r", b"INFO\r"):
        return "redis", {}
    if data[:1] == b"\x10" and (b"MQTT" in data[:16] or b"MQIsdp" in data[:16]):
        return "mqtt", {}
    if len(data) >= 16:
        opcode = struct.unpack("<i", data[12:16])[0]
        length = struct.unpack("<i", data[0:4])[0]
        if opcode in (2004, 2013) and 16 <= length <= 48 * 1024**2:
            return "mongodb", {"opcode": opcode}
    if len(data) >= 8:
        length, code = struct.unpack("!ii", data[:8])
        if code in (196608, 80877103, 80877104) and 8 <= length <= 10_000:
            names = {196608: "startup", 80877103: "ssl_request", 80877104: "gss_request"}
            return "postgres", {"message": names[code]}
    if len(data) >= 8 and data[2:4] == b"\x00\x00":
        length = struct.unpack("!H", data[4:6])[0]
        if 2 <= length <= 254 and len(data) >= 7:
            return "modbus", {"unit": data[6], "function": data[7]}
    if len(data) >= 24:
        command, status = struct.unpack("<H", data[:2])[0], struct.unpack("<I", data[8:12])[0]
        # The status word is 0 in an EtherNet/IP request; requiring it keeps other protocols
        # whose first two bytes happen to equal a command (frp login opens with 'o' = 0x006f)
        # from being read as ENIP.
        if command in (0x0004, 0x0063, 0x0065, 0x006F, 0x0070) and status == 0:
            return "enip", {"command": command}
    return "unknown", {}
