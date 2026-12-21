"""Slips in the page that a browser forgives and a reader does not."""

import re
from pathlib import Path

import flensburg.console

STATIC = Path(flensburg.console.__file__).parent / "static"
HTML = (STATIC / "index.html").read_text()
CSS = (STATIC / "app.css").read_text()
JS = (STATIC / "app.js").read_text()


def _luminance(colour):
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (x / 12.92 if x <= .04045 else ((x + .055) / 1.055) ** 2.4 for x in parts)
    return .2126 * r + .7152 * g + .0722 * b


def _contrast(a, b):
    lo, hi = sorted((_luminance(a), _luminance(b)))
    return (hi + .05) / (lo + .05)


def test_text_is_readable_on_every_surface():
    var = dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", CSS))
    for text in ("text", "text-2", "text-3", "listed-text", "unlisted"):
        for surface in ("bg", "bg-2", "panel"):
            assert _contrast(var[text], var[surface]) >= 4.5, (text, surface)


def test_every_control_has_a_name():
    labelled = set(re.findall(r'<label[^>]* for="([\w-]+)"', HTML))
    outside = re.sub(r"<label\b.*?</label>", "", HTML, flags=re.S)
    for tag in re.findall(r"<(?:select|input|textarea)\b[^>]*>", outside):
        ident = re.search(r'id="([\w-]+)"', tag)
        assert ("aria-label" in tag or ident and ident.group(1) in labelled), tag


def test_the_map_keeps_its_column_without_the_filters():
    for part, column in (("filters", 1), ("center", 2), ("side", 3)):
        assert f".{part} {{ grid-column: {column}; }}" in CSS


def test_rows_that_open_something_work_from_the_keyboard():
    # A click handler on a row goes through pressable(); the live list has its own keys.
    rows = re.findall(r"\b(?:tr|li|item)\.addEventListener\(\"click\".*", JS)
    assert all("openDetail" in r or "onPress" in r for r in rows), rows


def test_every_kind_of_pattern_can_be_chosen():
    from flensburg.console.correlate import KINDS
    menu = HTML[HTML.index('id="pattern-kind"'):].split("</select>")[0]
    assert set(re.findall(r'<option value="(\w+)"', menu)) == set(KINDS)


def test_every_reason_with_an_icon_has_a_rank():
    icons = set(re.findall(r'(\w+): "[^"]+"', JS.split("const WHY_ICON = {")[1].split("};")[0]))
    ranked = set(re.findall(r'"(\w+)"', JS.split("const WHY_RANK = [")[1].split("];")[0]))
    assert icons == ranked
