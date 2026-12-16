"""OpenCanary integration: configuration generator and log reader.

OpenCanary runs in its own container and writes JSON lines to a log file on a shared volume.
flensburg generates OpenCanary's configuration from its own port rules (so the two never disagree),
follows the log, and republishes each event as a ``decoy`` record. OpenCanary has no network
output of its own: the only way out of the sensor stays the flensburg feed.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .config import Config, HandlerKind
from .pipeline import Pipeline
from .protocols import printable
from .records import Record

#: Module of each OpenCanary log type, by the thousands digit(s) of the code.
_MODULES = {
    2: "ftp", 3: "http", 4: "ssh", 5: "portscan", 6: "telnet", 7: "httpproxy", 8: "mysql",
    9: "mssql", 10: "tftp", 11: "ntp", 12: "vnc", 13: "snmp", 14: "rdp", 15: "sip", 16: "git",
    17: "redis", 18: "tcpbanner", 19: "llmnr", 20: "mongodb",
}
#: MySQL "connection made" uses a 9xxx code in OpenCanary.
_SPECIAL = {9003: "mysql"}

_SECRET_KEY = re.compile(
    r"(?i)(user|username|pass|passwd|password|login|credentials?|secret|token|key"
    r"|auth|authorization|.*hash.*|.*response.*)")
MAX_FIELDS = 24
FIELD_MAX = 256
#: Lines read per poll before yielding.
BATCH = 500
POLL_S = 1.0
LINE_MAX = 64 * 1024

# Every module OpenCanary knows, so the generated configuration switches off all but ours.
_ALL_MODULES = ("ftp", "git", "http", "https", "httpproxy", "llmnr", "mongodb", "mssql", "mysql",
                "ntp", "portscan", "rdp", "redis", "sip", "smb", "snmp", "ssh", "tcpbanner",
                "telnet", "tftp", "vnc")


def module_of(logtype: int) -> str:
    return _SPECIAL.get(logtype) or _MODULES.get(logtype // 1000, "unknown")


def build_config(cfg: Config) -> dict[str, Any]:
    """OpenCanary configuration matching the ``opencanary`` rules of ``cfg``."""
    conf: dict[str, Any] = {
        "device.node_id": cfg.sensor.name,
        "device.listen_addr": "",
        "ip.ignorelist": [],
        "logtype.ignorelist": [],
    }
    for module in _ALL_MODULES:
        conf[f"{module}.enabled"] = False
    for rule in cfg.ports.rules:
        if rule.handler is HandlerKind.OPENCANARY and rule.module:
            conf[f"{rule.module}.enabled"] = True
            conf[f"{rule.module}.port"] = rule.ports[0]
    conf["logger"] = {
        "class": "PyLogger",
        "kwargs": {
            "formatters": {"plain": {"format": "%(message)s"}},
            "handlers": {
                "file": {
                    "class": "logging.handlers.RotatingFileHandler",
                    "filename": str(cfg.opencanary.log_path),
                    "maxBytes": cfg.opencanary.log_max_bytes,
                    "backupCount": 1,
                    "formatter": "plain",
                }
            },
        },
    }
    return conf


def _clean(value: Any, depth: int = 0) -> Any:
    """Bound and escape a value taken from the log (it may carry attacker data)."""
    if isinstance(value, str):
        return printable(value.encode("utf-8", "replace"), FIELD_MAX)
    if isinstance(value, bool | int | float) or value is None:
        return value
    if isinstance(value, dict) and depth < 2:
        return {printable(str(k).encode(), 64): _clean(v, depth + 1)
                for k, v in list(value.items())[:MAX_FIELDS]}
    if isinstance(value, list) and depth < 2:
        return [_clean(v, depth + 1) for v in value[:MAX_FIELDS]]
    return printable(str(value).encode("utf-8", "replace"), FIELD_MAX)


def _redact(logdata: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    changed = False
    out: dict[str, Any] = {}
    auth_command = str(logdata.get("CMD", "")).upper() == "AUTH"  # Redis AUTH <password>
    for key, value in logdata.items():
        secret = _SECRET_KEY.fullmatch(key) or (auth_command and key.upper() == "ARGS")
        if secret and value not in (None, ""):
            out[key] = "[redacted]"
            changed = True
        else:
            out[key] = value
    return out, changed


def to_record(event: dict[str, Any], pipeline: Pipeline, capture_credentials: bool
              ) -> Record | None:
    """Turn one OpenCanary event into a ``decoy`` record, or ``None`` for system messages."""
    logtype = event.get("logtype")
    src = event.get("src_host")
    if not isinstance(logtype, int) or logtype < 2000 or not isinstance(src, str) or not src:
        return None
    logdata = event.get("logdata")
    logdata = logdata if isinstance(logdata, dict) else {}
    redacted = False
    if not capture_credentials:
        logdata, redacted = _redact(logdata)
    detail: dict[str, Any] = {
        "handler": "opencanary",
        "module": module_of(logtype),
        "logtype": logtype,
        "logdata": _clean(logdata),
    }
    if redacted:
        detail["redacted"] = True
    if detail["module"] == "rdp" and isinstance(logdata, dict) and not any(
            v not in (None, "", "null") for v in logdata.values()):
        # OpenCanary logs an RDP connection twice at the same instant: once with the mstshash
        # cookie and once with only a null user name. The companion cookie event stands for the
        # connection, so the empty one is dropped instead of being counted as a second event.
        return None
    if isinstance(event.get("utc_time"), str):
        detail["decoy_time"] = printable(event["utc_time"].encode(), 64)

    def port(name: str) -> int | None:
        value = event.get(name)
        return value if isinstance(value, int) and 0 < value < 65536 else None

    return Record(
        kind="decoy",
        src_ip=printable(src.encode(), 64),
        src_port=port("src_port"),
        dst_port=port("dst_port"),
        proto="tcp",
        sensor=pipeline.sensor,
        seq=pipeline.sequencer.next(),
        detail=detail,
    )


class LogFollower:
    """Follow OpenCanary's log across rotations, remembering the position in a state file."""

    def __init__(self, path: Path, state_path: Path, pipeline: Pipeline,
                 capture_credentials: bool, stale_after_s: int) -> None:
        self.path = path
        self.state_path = state_path
        self.pipeline = pipeline
        self.capture_credentials = capture_credentials
        self.stale_after_s = stale_after_s
        self.inode: int | None = None
        self.offset = 0
        self.last_line_at: float | None = None
        self._load_state()

    def _load_state(self) -> None:
        try:
            state = json.loads(self.state_path.read_text())
            self.inode, self.offset = int(state["inode"]), int(state["offset"])
        except (OSError, ValueError, KeyError, TypeError):
            self.inode, self.offset = None, 0

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"inode": self.inode, "offset": self.offset}))
        os.replace(tmp, self.state_path)

    @property
    def stale(self) -> bool:
        reference = self.last_line_at
        if reference is None:
            try:
                reference = self.path.stat().st_mtime
            except OSError:
                return True
        return time.time() - reference > self.stale_after_s

    def poll(self) -> int:
        """Read new complete lines. Returns how many were read."""
        counters = self.pipeline.counters
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return 0
        if stat.st_ino != self.inode or stat.st_size < self.offset:
            # New or rotated file: start from its beginning.
            self.inode, self.offset = stat.st_ino, 0
        if stat.st_size == self.offset:
            return 0
        read = 0
        with self.path.open("rb") as fh:
            fh.seek(self.offset)
            for _ in range(BATCH):
                line = fh.readline(LINE_MAX + 1)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) > LINE_MAX:  # absurdly long line: skip it
                        counters["opencanary_lines_too_long"] += 1
                        fh.readline()
                        self.offset = fh.tell()
                        continue
                    break  # partial line, still being written
                self.offset = fh.tell()
                read += 1
                self._handle(line)
        self._save_state()
        if read:
            self.last_line_at = time.time()
        return read

    def _handle(self, line: bytes) -> None:
        counters = self.pipeline.counters
        counters["opencanary_lines"] += 1
        try:
            event = json.loads(line)
        except ValueError:
            counters["opencanary_malformed"] += 1
            return
        if not isinstance(event, dict):
            counters["opencanary_malformed"] += 1
            return
        record = to_record(event, self.pipeline, self.capture_credentials)
        if record is None:
            counters["opencanary_system_messages"] += 1
            return
        self.pipeline.offer(record)

    async def run(self) -> None:
        while True:
            try:
                while self.poll() >= BATCH:
                    await asyncio.sleep(0)
            except OSError:
                self.pipeline.counters["opencanary_read_errors"] += 1
            await asyncio.sleep(POLL_S)
