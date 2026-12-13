"""Output records in the ``flensburg/1`` format."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import count
from typing import Any

from . import SCHEMA_VERSION


def utc_now() -> str:
    """RFC 3339 timestamp in UTC with millisecond precision."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(slots=True)
class Record:
    kind: str
    src_ip: str
    proto: str
    sensor: str
    seq: int
    ts: str = field(default_factory=utc_now)
    src_port: int | None = None
    dst_port: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "seq": self.seq,
            "ts": self.ts,
            "sensor": self.sensor,
            "kind": self.kind,
            "src_ip": self.src_ip,
        }
        if self.src_port is not None:
            data["src_port"] = self.src_port
        if self.dst_port is not None:
            data["dst_port"] = self.dst_port
        data["proto"] = self.proto
        data["detail"] = self.detail
        return data

    def to_json(self) -> str:
        # ensure_ascii keeps every line plain ASCII, whatever a client sent.
        return json.dumps(self.to_dict(), ensure_ascii=True, separators=(",", ":"))


class Sequencer:
    """Strictly increasing record numbers.

    Until the archive exists, numbering starts from ``start`` at every launch; the archive will
    resume from its last stored number.
    """

    def __init__(self, start: int = 1) -> None:
        self._counter = count(start)

    def next(self) -> int:
        return next(self._counter)
