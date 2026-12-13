"""flensburg is a general-purpose tool. Some names must never appear in this repository.

The test compares SHA-256 hashes of every word in tracked text files with a short list, so the
words themselves never have to be written here.
"""

import hashlib
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_SHA256 = {
    "bd4061c1bccb0b8049423aa8f83ce71647fb04cac28d0cdb4a5990a08a38540b",
    "381e0e8ba93f998c90d9514b3dce9062b83cfbdcd8ee5c5ded568d01d28e8fa3",
    "296b94993766554d5561fb97fa9910c12c40bba9ed955deeae95191145bb29c6",
    # former project names
    "6c1010945aca46b2956b00b64ad03b8c657d4daada5f5ef8edc5e3b0700c3b77",
    "80725772986ede112b8e8bef99b2669106fbe251b8ad8952a52e7f60d7950ff2",
}

#: Lengths of the forbidden terms, so they are also caught inside longer words.
LENGTHS = (5, 7, 11)

WORD = re.compile(r"[a-z]+")


def _has_forbidden(word: str) -> bool:
    for length in LENGTHS:
        for start in range(len(word) - length + 1):
            chunk = word[start:start + length].encode()
            if hashlib.sha256(chunk).hexdigest() in FORBIDDEN_SHA256:
                return True
    return False


def test_detector_works():
    assert _has_forbidden("x" + "see" + "tact" + "y")
    assert not _has_forbidden("flensburg")
    assert _has_forbidden("me" + "tox")
    assert _has_forbidden("wan" + "ze")


def _tracked_files() -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        return [ROOT / line for line in out.splitlines() if line]
    except (OSError, subprocess.CalledProcessError):
        return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]


def test_no_forbidden_terms():
    hits = []
    for path in _tracked_files():
        try:
            text = path.read_text(encoding="utf-8").lower()
        except (UnicodeDecodeError, OSError):
            continue
        if any(_has_forbidden(word) for word in set(WORD.findall(text))):
            hits.append(str(path.relative_to(ROOT)))
    assert not hits, f"forbidden term found in: {', '.join(sorted(hits))}"
