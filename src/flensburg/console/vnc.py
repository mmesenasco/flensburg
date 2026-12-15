"""Recover the password of a VNC login attempt from the decoy's challenge and response.

VNC's "VNC authentication" sends a 16-byte random challenge; the client encrypts it with DES,
using the password (at most 8 characters, zero-padded, each byte's bits reversed) as the key,
and sends the result back. The decoy logs both, so a password can be checked offline: encrypt
the challenge with a candidate and compare.

Candidates are the passwords bots use elsewhere on the antennas (they reuse their lists across
services) and a short list of VNC defaults. Nothing is sent anywhere.

DES is implemented here from its public specification (FIPS 46-3); it is used only to compare
with what a client sent, never to protect anything.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

try:
    # The optional wordlist pass uses OpenSSL's DES (single DES as TripleDES with the key
    # repeated three times), which is hundreds of times faster than the pure-Python DES below
    # and makes a dictionary of tens of thousands of words practical even on a Raspberry Pi.
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as _TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher
    from cryptography.hazmat.primitives.ciphers import modes as _modes
    HAVE_FAST_DES = True
except ImportError:  # pragma: no cover - cryptography is an optional dependency
    HAVE_FAST_DES = False

# --- DES tables (FIPS 46-3) ---------------------------------------------------------------

_IP = (58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7)
_FP = (40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25)
_E = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
      16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31,
      32, 1)
_P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25)
_PC1 = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27,
        19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
_PC2 = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13,
        2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42,
        50, 36, 29, 32)
_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_S = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
     11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1,
     7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
     10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
     4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14,
     12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8,
     7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
     12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
     13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
     10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
     2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
     14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
     15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
     12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
     10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
     11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
     8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)


def _permute(value: int, table: tuple[int, ...], width: int) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (width - pos)) & 1)
    return out


def subkeys(key: bytes) -> list[int]:
    k = _permute(int.from_bytes(key, "big"), _PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    out = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        out.append(_permute((c << 28) | d, _PC2, 56))
    return out


def _byte_tables(table: tuple[int, ...], width: int) -> list[list[int]]:
    """For a permutation of a ``width``-bit value: one table per input byte, so a whole
    permutation is a handful of lookups OR-ed together."""
    nbytes = width // 8
    out = []
    for i in range(nbytes):
        shift = width - 8 * (i + 1)
        out.append([_permute(v << shift, table, width) for v in range(256)])
    return out


_IP_T = _byte_tables(_IP, 64)
_FP_T = _byte_tables(_FP, 64)
_E_T = _byte_tables(_E, 32)
# S-box and P in one step: for box i, its 6 input bits -> the permuted 32-bit output.
_SP = []
for _i in range(8):
    _row = []
    for _six in range(64):
        _r = ((_six & 0x20) >> 4) | (_six & 1)
        _c = (_six >> 1) & 0xF
        _row.append(_permute(_S[_i][_r * 16 + _c] << (28 - 4 * _i), _P, 32))
    _SP.append(_row)


def _lookup(value: int, tables: list[list[int]], width: int) -> int:
    out = 0
    for i, t in enumerate(tables):
        out |= t[(value >> (width - 8 * (i + 1))) & 0xFF]
    return out


def encrypt_block(block: bytes, keys: list[int]) -> bytes:
    """One DES block, with the table-driven rounds (the same result as the textbook steps in
    encrypt_block_slow, about ten times faster)."""
    v = _lookup(int.from_bytes(block, "big"), _IP_T, 64)
    left, right = v >> 32, v & 0xFFFFFFFF
    e0, e1, e2, e3 = _E_T
    sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7 = _SP
    for k in keys:
        x = (e0[right >> 24] | e1[(right >> 16) & 0xFF] | e2[(right >> 8) & 0xFF]
             | e3[right & 0xFF]) ^ k
        f = (sp0[(x >> 42) & 63] | sp1[(x >> 36) & 63] | sp2[(x >> 30) & 63]
             | sp3[(x >> 24) & 63] | sp4[(x >> 18) & 63] | sp5[(x >> 12) & 63]
             | sp6[(x >> 6) & 63] | sp7[x & 63])
        left, right = right, left ^ f
    return _lookup((right << 32) | left, _FP_T, 64).to_bytes(8, "big")


def encrypt_block_slow(block: bytes, keys: list[int]) -> bytes:
    v = _permute(int.from_bytes(block, "big"), _IP, 64)
    left, right = v >> 32, v & 0xFFFFFFFF
    for k in keys:
        x = _permute(right, _E, 32) ^ k
        out = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 0x3F
            row = ((six & 0x20) >> 4) | (six & 1)
            col = (six >> 1) & 0xF
            out = (out << 4) | _S[i][row * 16 + col]
        left, right = right, left ^ _permute(out, _P, 32)
    return _permute((right << 32) | left, _FP, 64).to_bytes(8, "big")


def vnc_key(password: str) -> bytes:
    raw = password.encode("latin-1", "replace")[:8].ljust(8, b"\x00")
    return bytes(int(f"{b:08b}"[::-1], 2) for b in raw)


# Passwords VNC servers are often left with. Ours, from vendor manuals and common habits.
VNC_DEFAULTS = ("", "password", "123456", "12345678", "1234", "admin", "vnc", "1", "12345",
                "111111", "qwerty", "000000", "root", "pass", "test", "1234567", "abc123",
                "letmein", "secret", "changeme", "default", "guest", "user", "raspberry",
                "admin123", "Passw0rd", "passw0rd", "P@ssw0rd", "666666", "888888")


class VncCracker:
    """Tries candidates against VNC challenge/response pairs; keeps the key schedules."""

    def __init__(self, max_candidates: int = 400) -> None:
        self.max_candidates = max_candidates
        self.candidates: OrderedDict[str, None] = OrderedDict((p, None) for p in VNC_DEFAULTS)
        self.schedules: dict[str, list[int]] = {}
        self.cracked = 0            # recovered inline from learned/default candidates
        self.cracked_dict = 0       # recovered from the operator's wordlist, in the background
        # The operator's wordlist, as (password, prepared OpenSSL cipher), tried after the
        # candidates. Static once loaded; built only when cryptography is available.
        self.dictionary: list[tuple[str, Any]] = []
        self.dictionary_skipped = 0  # words dropped because cryptography is not installed

    def load_dictionary(self, words: Iterable[str], max_n: int) -> int:
        """Prepare a wordlist, deduplicated on the 8-character VNC key.

        VNC reads only the first eight characters, so longer passwords collapse; this keeps the
        list small whatever file is given. Returns how many distinct keys were loaded; 0 (with
        ``dictionary_skipped`` set) when cryptography is missing, since the pure-Python DES is
        too slow for a dictionary.
        """
        self.dictionary = []
        self.dictionary_skipped = 0
        if max_n <= 0:
            return 0
        seen: set[str] = set()
        for word in words:
            key = str(word).rstrip("\r\n")[:8]
            if not key or key in seen:
                continue
            seen.add(key)
            if not HAVE_FAST_DES:
                self.dictionary_skipped += 1
            else:
                # VNC authentication is DES-ECB; this matches the protocol, it protects nothing.
                enc = _Cipher(_TripleDES(vnc_key(key) * 3), _modes.ECB()).encryptor()  # noqa: S305
                self.dictionary.append((key, enc))
            if len(seen) >= max_n:
                break
        return len(self.dictionary)

    def load_file(self, path: Path, max_n: int) -> int:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                return self.load_dictionary((line.rstrip("\n") for line in fh), max_n)
        except OSError as exc:
            log.warning("VNC wordlist %s: %s", path, exc)
            return 0

    def learn(self, password: str | None) -> None:
        """Remember a password a bot used elsewhere; the newest are kept."""
        if not password or password.startswith(("[", "<")) or len(password) > 64:
            return
        key = password[:8]
        self.candidates.pop(key, None)
        self.candidates[key] = None
        while len(self.candidates) > self.max_candidates:
            old, _ = self.candidates.popitem(last=False)
            self.schedules.pop(old, None)

    @staticmethod
    def _pair(challenge_hex: str, response_hex: str) -> tuple[bytes, bytes, bytes, bytes] | None:
        try:
            challenge = bytes.fromhex(challenge_hex)
            response = bytes.fromhex(response_hex)
        except ValueError:
            return None
        if len(challenge) != 16 or len(response) != 16:
            return None
        return challenge[:8], challenge[8:], response[:8], response[8:]

    def crack(self, challenge_hex: str, response_hex: str) -> str | None:
        """Try the learned passwords and the VNC defaults (fast; safe on the event loop)."""
        pair = self._pair(challenge_hex, response_hex)
        if pair is None:
            return None
        first, second, wanted, wanted2 = pair
        for password in reversed(self.candidates):
            keys = self.schedules.get(password)
            if keys is None:
                keys = self.schedules[password] = subkeys(vnc_key(password))
            if encrypt_block(first, keys) == wanted and encrypt_block(second, keys) == wanted2:
                self.cracked += 1
                return password
        return None

    def crack_dictionary(self, challenge_hex: str, response_hex: str) -> str | None:
        """Try the operator's wordlist. Heavier, so run it off the event loop (a thread).

        Not re-entrant: the OpenSSL cipher objects are reused, so one dictionary crack must
        finish before the next starts (the console runs them from a single worker)."""
        try:
            challenge = bytes.fromhex(challenge_hex)
            response = bytes.fromhex(response_hex)
        except ValueError:
            return None
        if len(challenge) != 16 or len(response) != 16 or not self.dictionary:
            return None
        for password, enc in self.dictionary:
            if enc.update(challenge) == response:
                self.cracked_dict += 1
                return password
        return None
