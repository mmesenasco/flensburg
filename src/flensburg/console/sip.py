"""Reads SIP requests: who asks what of a phone system, and with which tool.

Scanners look for exchanges (PBX) that answer, register a guessed extension, or connect a call
for a stranger, which is how toll fraud starts. The header order, the shape of the branch and of
the Call-ID, and the User-Agent say which tool wrote the request. Nothing is ever answered.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..protocols import printable

METHODS = ("INVITE", "REGISTER", "OPTIONS", "ACK", "BYE", "CANCEL", "SUBSCRIBE", "NOTIFY",
           "MESSAGE", "INFO", "PUBLISH", "REFER", "UPDATE", "PRACK")
REQUEST = re.compile(r"\A(" + "|".join(METHODS) + r") (\S{1,300}) SIP/2\.0(?:\r?\n|\Z)")
URI = re.compile(r"(?i)sips?:(?:([^@\s;>]{0,120})@)?(\[[0-9a-f:.]+\]|[^\s;:>?]{1,120})")
VIA = re.compile(r"(?i)SIP/2\.0/\w+\s+(\[[0-9a-f:.]+\]|[^\s;:]+)(?::(\d{1,5}))?")
BRANCH = re.compile(r"(?i);\s*branch=([^\s;,]{1,200})")
COMPACT = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
           "l": "content-length", "c": "content-type", "s": "subject", "k": "supported"}
COOKIE = "z9hG4bK"  # what every branch starts with since RFC 3261
MAX_HEADERS = 40


def shape(value: str) -> str:
    """The form of a made-up identifier, not its value: ``call-991`` is ``alnum4-dig``."""
    left, at, _ = value.rpartition("@")
    if at:
        return shape(left) + "@host"
    # Judged over the whole value: one group of a UUID may happen to be all digits.
    runs = re.findall(r"[0-9A-Za-z]+", value)
    letters = "".join(runs)
    # Short words such as "abc" are hexadecimal only by accident.
    is_hex = (not letters.isdigit() and max(map(len, runs), default=0) >= 8
              and re.fullmatch(r"[0-9a-fA-F]+", letters) is not None)

    def run(m: re.Match) -> str:
        if is_hex:
            return f"hex{len(m.group(0))}"
        # Numbers change length from one request to the next, random strings do not.
        return "dig" if m.group(0).isdigit() else f"alnum{len(m.group(0))}"

    return re.sub(r"[0-9A-Za-z]+", run, value)[:80]


def parse(data: bytes) -> dict[str, Any] | None:
    """The request, its headers and its fingerprint; None when it is not a SIP request."""
    text = data[:8192].decode("latin-1")
    m = REQUEST.match(text)
    if m is None:
        return None
    head = re.split(r"\r?\n\r?\n", text[m.end():], maxsplit=1)
    order: list[str] = []
    headers: dict[str, str] = {}
    for line in re.split(r"\r?\n", head[0])[:MAX_HEADERS]:
        name, colon, value = line.partition(":")
        if not colon or not re.fullmatch(r"[A-Za-z-]{1,40}\s*", name):
            continue
        key = name.strip().lower()
        key = COMPACT.get(key, key)
        order.append(name.strip())
        headers.setdefault(key, value.strip())
    out: dict[str, Any] = {"method": m.group(1), "uri": _show(m.group(2)),
                           # Without the blank line after the headers the request was cut.
                           "complete": len(head) > 1}
    uri = URI.match(m.group(2))
    if uri:
        out["extension"] = _show(uri.group(1) or "")
    via = VIA.match(headers.get("via", ""))
    if via:
        out["via"] = _show(via.group(1).strip("[]"))
        branch = BRANCH.search(headers["via"])
        if branch:
            value = branch.group(1)
            out["branch"] = _show(value)
            out["branch_shape"] = COOKIE + shape(value[len(COOKIE):]) \
                if value.startswith(COOKIE) else shape(value)
    for key, name in (("user-agent", "user_agent"), ("call-id", "call_id"), ("from", "from"),
                      ("to", "to"), ("contact", "contact")):
        if headers.get(key):
            out[name] = _show(headers[key])
    if headers.get("call-id"):
        out["call_id_shape"] = shape(headers["call-id"])
    if out["complete"]:
        # Header names in their order and case, as each tool writes them.
        out["headers"] = hashlib.blake2b(",".join(order).encode("latin-1"),
                                         digest_size=4).hexdigest()
    return out


def _show(value: str) -> str:
    return printable(value.encode("latin-1"), 160)


def dissection(sip: dict[str, Any], src_ip: str = "") -> dict[str, Any]:
    """The request as the profile shows it."""
    names = (("method", "method"), ("uri", "asked for"), ("extension", "extension or number"),
             ("user_agent", "user agent"), ("from", "from"), ("to", "to"),
             ("contact", "contact"), ("branch", "branch"), ("call_id", "Call-ID"))
    fields = [[label, sip[key]] for key, label in names if sip.get(key)]
    if sip.get("via"):
        same = " (the sender itself)" if sip["via"] == src_ip else ""
        fields.append(["via", sip["via"] + same])
    hint = {"INVITE": "Asks the exchange to place a call. From a stranger it checks whether calls "
                      "go through without a login: the first step of toll fraud.",
            "REGISTER": "Tries to sign in as an extension, to place calls in its name.",
            "OPTIONS": "Asks what the server supports: the usual way to find exchanges.",
            }.get(sip["method"], "A SIP request.")
    if not sip["complete"]:
        hint += " The request is incomplete: later headers, often the user agent, are missing."
    return {"id": "sip", "protocol": f"SIP {sip['method']}", "fields": fields, "hint": hint}


def identity(sip: dict[str, Any]) -> list[list[str]]:
    """What tells the tool, as a client label; nothing for a request that was cut."""
    if not sip["complete"]:
        return []
    says = [sip.get("user_agent", "no user agent")[:60]]
    if sip.get("branch_shape"):
        says.append("branch " + sip["branch_shape"])
    if sip.get("call_id_shape"):
        says.append("Call-ID " + sip["call_id_shape"])
    return [["sip", " · ".join(says) + " · headers " + sip["headers"]]]
