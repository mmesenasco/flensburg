"""Enriches records and fans them out to connected browsers."""

from __future__ import annotations

import asyncio
import itertools
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .geo import Geo
from .ioc import IocStore

QUEUE_MAX = 5000


def short_detail(rec: dict[str, Any]) -> str:
    """A few words that tell records apart in a list: protocol, decoy module, tarpit style."""
    d = rec.get("detail") or {}
    kind = rec.get("kind")
    if kind == "payload":
        proto = d.get("protocol", "")
        extra = d.get("path") or d.get("sni") or d.get("banner") or d.get("request") or ""
        return f"{proto} {extra}".strip()[:120]
    if kind == "decoy":
        return f"{d.get('module', '')} {d.get('logtype', '')}".strip()[:120]
    if kind in ("tarpit_enter", "tarpit_exit"):
        held = f" {d.get('duration_s')}s" if "duration_s" in d else ""
        return f"{d.get('style', '')}{held}"
    if kind == "summary":
        counts = d.get("counts") or {}
        return " ".join(f"{k}:{v}" for k, v in sorted(counts.items()))[:120]
    return ""


@dataclass(eq=False)
class Subscriber:
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(QUEUE_MAX))
    dropped: int = 0


class Hub:
    def __init__(self, geo: Geo, ioc: IocStore, buffer: int) -> None:
        self.geo = geo
        self.ioc = ioc
        self.buffer: deque[str] = deque(maxlen=buffer)
        self.subscribers: set[Subscriber] = set()
        self.ids = itertools.count(1)
        self.total = 0
        self.gaps: dict[str, int] = {}

    def enrich(self, antenna: str, rec: dict[str, Any]) -> dict[str, Any]:
        ip = str(rec.get("src_ip", ""))
        event: dict[str, Any] = {
            "id": next(self.ids),
            "a": antenna,
            "seq": rec.get("seq"),
            "ts": rec.get("ts"),
            "k": rec.get("kind"),
            "ip": ip,
            "p": rec.get("proto"),
            "x": short_detail(rec),
            "d": rec.get("detail") or {},
        }
        if "src_port" in rec:
            event["sp"] = rec["src_port"]
        if "dst_port" in rec:
            event["dp"] = rec["dst_port"]
        geo = self.geo.lookup(ip) if ip else None
        if geo:
            event["g"] = geo
        hits = self.ioc.match(ip) if ip else []
        if hits:
            event["i"] = hits
        return event

    def publish(self, antenna: str, rec: dict[str, Any]) -> None:
        event = self.enrich(antenna, rec)
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        self.total += 1
        self.buffer.append(line)
        for sub in self.subscribers:
            try:
                sub.queue.put_nowait(line)
            except asyncio.QueueFull:
                sub.dropped += 1

    def gap(self, antenna: str, data: str) -> None:
        self.gaps[antenna] = self.gaps.get(antenna, 0) + 1

    def subscribe(self) -> Subscriber:
        sub = Subscriber()
        self.subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        self.subscribers.discard(sub)

    def backlog(self, limit: int) -> list[str]:
        if limit <= 0:
            return []
        return list(self.buffer)[-limit:]
