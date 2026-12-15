"""Small fixes and additions to OpenCanary 0.9.10, applied when the image is built.

OpenCanary is BSD-3-Clause; these edits keep its licence and are listed in docs/opencanary.md.
Each one replaces an exact piece of the installed module, and the build fails if the piece is
not found (a new OpenCanary version needs the patches checked again).

1. MSSQL: the password of a SQL login was lost on Python 3 (the decoding read bytes as
   characters and failed silently). It is now decoded as the protocol describes: each byte
   XOR 0xA5, then its two halves swapped.
2. RDP: besides the ``mstshash`` cookie, the protocols the client requests (standard RDP, TLS,
   CredSSP...) and a load-balancer routing token, when there is one: hints of the tool.
3. MySQL: the challenge (salt) the decoy sent, so that the response can be checked offline
   against passwords seen elsewhere.
4. VNC: the protocol version the client asked for.
"""

from __future__ import annotations

import sys
from pathlib import Path

import opencanary.modules as modules

ROOT = Path(modules.__file__).parent

PATCHES: list[tuple[str, str, str]] = [
    ("mssql.py",
     """        def decodePassChar(c):
            # https://msdn.microsoft.com/en-us/library/dd304019.aspx
            c = ord(c) ^ 0xA5
            return chr(((c & 0x0F) << 4) | (c >> 4))
""",
     """        def decodePassChar(c):
            # https://msdn.microsoft.com/en-us/library/dd304019.aspx
            c = (c if isinstance(c, int) else ord(c)) ^ 0xA5
            return ((c & 0x0F) << 4) | (c >> 4)
"""),
    ("mssql.py",
     """                    _fdata = "".join(map(decodePassChar, _fdata))""",
     """                    _fdata = bytes(map(decodePassChar, _fdata))"""),
    ("rdp.py",
     """        username = match and match.groupdict().get("username")
        # Log the connection attempt
        self.factory.log(logdata={"USERNAME": username}, transport=self.transport)""",
     """        username = match and match.groupdict().get("username")
        logdata = {"USERNAME": username}
        # rdpNegReq at the end of the connection request: type 1, flags, length 8, protocols.
        if self.initial_connection and len(data) >= 19 and data[-8] == 0x01 and data[-6] == 8:
            requested = int.from_bytes(data[-4:], "little")
            names = [name for bit, name in ((1, "TLS"), (2, "CredSSP"), (4, "RDSTLS"),
                                            (8, "CredSSP-EarlyAuth"), (16, "RDSAAD"))
                     if requested & bit]
            logdata["RDP_PROTOCOLS"] = "+".join(names) or "standard RDP"
        elif self.initial_connection and len(data) > 11:
            logdata["RDP_PROTOCOLS"] = "no negotiation"
        token = re.search(r"Cookie: msts=(?P<token>[0-9.]+)", decoded_data)
        if token:
            logdata["RDP_ROUTING_TOKEN"] = token.group("token")[:40]
        # Log the connection attempt
        self.factory.log(logdata=logdata, transport=self.transport)"""),
    ("mysql.py",
     """        salt1, salt2 = self.gen_salt(8), self.gen_salt(12)""",
     """        salt1, salt2 = self.gen_salt(8), self.gen_salt(12)
        self.salt = salt1 + salt2"""),
    ("mysql.py",
     """                    logdata = {"USERNAME": username, "PASSWORD": password}""",
     """                    logdata = {"USERNAME": username, "PASSWORD": password,
                               "SALT": getattr(self, "salt", b"").hex()}"""),
    ("vnc.py",
     """        client_ver = data[4:-1]
""",
     """        client_ver = data[4:-1]
        self.client_version = data[:-1].decode("ascii", "replace")
"""),
    ("vnc.py",
     """        logdata = {
            "VNC Server Challenge": self.challenge.hex(),""",
     """        logdata = {
            "VNC Client Version": getattr(self, "client_version", ""),
            "VNC Server Challenge": self.challenge.hex(),"""),
]


def main() -> int:
    for name, old, new in PATCHES:
        path = ROOT / name
        text = path.read_text(encoding="utf-8")
        if text.count(old) != 1:
            print(f"patch for {name} does not apply: OpenCanary changed", file=sys.stderr)
            return 1
        path.write_text(text.replace(old, new), encoding="utf-8")
        print(f"patched {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
