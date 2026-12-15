"""A make-believe BusyBox shell behind Telnet, for the bots that log into routers and cameras.

Mirai and its many descendants log in over Telnet with factory passwords, check that they are
on a real BusyBox device (``/bin/busybox ECCHI`` must answer ``ECCHI: applet not found``),
look at the CPU and at an ELF header to pick the right binary, then download and run their
loader. This handler plays along just far enough for that last step to happen, and records
every command of the session.

Nothing the client types is executed, and nothing is fetched: ``wget``, ``curl``, ``tftp`` and
``ftpget`` only pretend. The commands, and the addresses they name, go into one ``session``
record when the connection ends. The answers are a small hand-written table, written for this
project from how BusyBox behaves on embedded devices.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import re
import shlex
import socket
import time
from collections import Counter
from collections.abc import Iterable

from .config import ShellConfig
from .pipeline import Pipeline
from .protocols import printable
from .records import Record


class ShellError(Exception):
    """A shell port could not be opened."""


IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA = 1, 3
# The server echoes and suppresses go-ahead, as a real telnetd does.
NEGOTIATION = bytes([IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, SGA])

MAX_LINE = 4096
MAX_COMMAND_TEXT = 300
REPLY_TEXT = 240  # bytes of each answer kept for the replay

APPLETS = frozenset((
    "ash", "awk", "basename", "busybox", "cat", "cd", "chmod", "chown", "cp", "cut", "date", "dd",
    "df", "dmesg", "echo", "env", "false", "free", "ftpget", "grep", "head", "hostname", "id",
    "ifconfig", "kill", "killall", "ln", "ls", "mkdir", "mount", "mv", "netstat", "nproc", "ps",
    "pwd", "reboot", "rm", "rmdir", "route", "sed", "sh", "sleep", "tail", "tar", "telnetd",
    "test", "tftp", "top", "touch", "true", "uname", "uptime", "wc", "wget", "which",
))

UNKNOWN_APPLET = re.compile(r"^[A-Za-z0-9_.-]{2,32}$")
URL = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s\"'<>;|`)]{3,200}")
HOST_TOKEN = re.compile(r"(?<![\w.-])((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?\b")
SPLIT = re.compile(r"\s*(?:;|&&|\|\||\||\n)\s*")
MAX_WRITTEN = 512 * 1024  # bytes kept of a file a bot writes byte by byte
REDIRECT = re.compile(r"\s*(?:\d?>>?|<)\s*(?:&\d|\S+)")


def strip_telnet(data: bytes) -> bytes:
    """Remove telnet commands (IAC sequences) from client data."""
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b != IAC:
            out.append(b)
            i += 1
            continue
        if i + 1 >= len(data):
            break
        cmd = data[i + 1]
        if cmd == IAC:
            out.append(IAC)
            i += 2
        elif cmd in (DO, DONT, WILL, WONT):
            i += 3
        elif cmd == SB:
            end = data.find(bytes([IAC, SE]), i + 2)
            i = len(data) if end < 0 else end + 2
        else:
            i += 2
    return bytes(out)


def unescape_echo(text: str) -> bytes:
    """What ``echo -e`` writes: \\NNN octal, \\xHH hex and the usual \\n \\t \\\\."""
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c != "\\" or i + 1 >= len(text):
            out += c.encode("latin-1", "replace")
            i += 1
            continue
        n = text[i + 1]
        if n == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", text[i + 2:])
            if m:
                out.append(int(m.group(0), 16))
                i += 2 + len(m.group(0))
                continue
        if n in "01234567":
            m = re.match(r"0?[0-7]{1,3}", text[i + 1:])
            if m:
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
        out += {"n": b"\n", "t": b"\t", "r": b"\r", "\\": b"\\", "a": b"\a",
                "c": b""}.get(n, ("\\" + n).encode("latin-1", "replace"))
        i += 2
    return bytes(out)


class Session:
    """The state of one emulated shell."""

    def __init__(self, cfg: ShellConfig) -> None:
        self.cfg = cfg
        self.cwd = "/"
        self.commands: list[str] = []
        self.times_ms: list[int] = []  # when each command came, from the start of the session
        self.replies: list[str] = []  # what the shell answered, shortened, for a replay
        self.downloads: list[str] = []
        self.echo_bytes = 0
        self.files: set[str] = set()
        self.written: dict[str, bytearray] = {}  # files built with echo -ne, for reconstruction
        self.elf: list[dict] = []  # ELF binaries written byte by byte, with their SHA-256

    def _resolve(self, path: str) -> str:
        """An absolute path from one the client typed, against the current directory."""
        if not path.startswith("/"):
            path = (self.cwd.rstrip("/") + "/" + path) if self.cwd != "/" else "/" + path
        parts: list[str] = []
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return "/" + "/".join(parts)

    @property
    def prompt(self) -> bytes:
        return f"[root@{self.cfg.hostname} {self.cwd}]# ".encode()

    def banner(self) -> bytes:
        return (f"\r\n\r\nBusyBox v{self.cfg.busybox_version} built-in shell (ash)\r\n"
                "Enter 'help' for a list of built-in commands.\r\n\r\n").encode()

    def note_download(self, text: str) -> None:
        for m in URL.finditer(text):
            if m.group(0) not in self.downloads and len(self.downloads) < 20:
                self.downloads.append(m.group(0))
        if not URL.search(text):
            for m in HOST_TOKEN.finditer(text):
                if m.group(0) not in self.downloads and len(self.downloads) < 20:
                    self.downloads.append(m.group(0))

    def run_line(self, line: str, at_ms: int | None = None) -> bytes:
        """Answer one line as BusyBox would (roughly)."""
        keep = len(self.commands) < self.cfg.max_commands
        if keep:
            self.commands.append(line[:MAX_COMMAND_TEXT])
            if at_ms is not None:
                self.times_ms.append(at_ms)
        out = bytearray()
        for part in SPLIT.split(line.strip()):
            if part:
                out += self.run(part)
        if keep and at_ms is not None:
            self.replies.append(out[:REPLY_TEXT].decode("utf-8", "replace"))
        return bytes(out)

    def run(self, command: str) -> bytes:
        redirect = REDIRECT.search(command)
        target = None
        append = False
        if redirect:
            m = re.search(r"(>>?)\s*(\S+)", command)
            if m:
                target, append = m.group(2), m.group(1) == ">>"
            command = REDIRECT.sub("", command)
        try:
            argv = shlex.split(command, posix=True)
        except ValueError:
            argv = command.split()
        if not argv:
            return b""
        name = argv[0].rsplit("/", 1)[-1]
        if name == "busybox":
            if len(argv) == 1:
                return self._busybox_help()
            applet = argv[1].rsplit("/", 1)[-1]
            if applet not in APPLETS and UNKNOWN_APPLET.match(applet):
                return f"{applet}: applet not found\r\n".encode()
            argv, name = argv[1:], applet
        output = self._applet(name, argv, command)
        if target is not None:
            self.files.add(target)
            if name == "echo":
                self.echo_bytes += len(output)
                self._write_file(target, output, append)
            return b""
        return output

    def _write_file(self, target: str, data: bytes, append: bool) -> None:
        """Keep the bytes a bot writes with ``echo -ne`` so an ELF it drops can be reconstructed
        and hashed, even when it downloads nothing."""
        path = self._resolve(target)
        buf = self.written.get(path)
        if buf is None or not append:
            if len(self.written) >= 8:
                return
            buf = self.written[path] = bytearray()
        if len(buf) < MAX_WRITTEN:
            buf += data[: MAX_WRITTEN - len(buf)]
        if bytes(buf[:4]) == b"\x7fELF" and not any(e["path"] == path for e in self.elf):
            self.elf.append({"path": path})
        for entry in self.elf:
            if entry["path"] == path:
                entry["bytes"] = len(buf)
                entry["sha256"] = hashlib.sha256(buf).hexdigest()

    def _applet(self, name: str, argv: list[str], command: str) -> bytes:
        cfg = self.cfg
        if name in ("sh", "ash", "shell", "system", "linuxshell", "start", "true", ":"):
            return b""
        if name == "enable":
            return b"-sh: enable: not found\r\n"
        if name == "echo":
            args = argv[1:]
            newline, escapes = True, False
            while args and args[0].startswith("-") and set(args[0][1:]) <= set("neE"):
                newline = newline and "n" not in args[0]
                escapes = escapes or "e" in args[0]
                args = args[1:]
            text = " ".join(args)
            data = unescape_echo(text) if escapes else text.encode("latin-1", "replace")
            return data + (b"\r\n" if newline else b"")
        if name == "cd":
            self.cwd = (argv[1] if len(argv) > 1 else "/")[:64]
            return b""
        if name == "pwd":
            return f"{self.cwd}\r\n".encode()
        if name in ("wget", "curl", "tftp", "ftpget", "tftpd"):
            self.note_download(command)
            if name == "wget" and URL.search(command):
                host = URL.search(command).group(0).split("/")[2]
                return (f"Connecting to {host}\r\n"
                        f"saving to '{argv[-1].rsplit('/', 1)[-1][:40]}'\r\n").encode()
            return b""
        if name == "cat":
            raw_path = argv[1] if len(argv) > 1 else ""
            path = self._resolve(raw_path)
            if path == "/proc/cpuinfo":
                return CPUINFO.encode()
            if path in ("/proc/mounts", "/etc/mtab"):
                return MOUNTS.encode()
            # Anti-honeypot checks: a real busybox device answers these, so the bot goes on.
            if path == "/proc/self/cmdline":
                return b"/bin/busybox\x00telnetd\x00"
            if re.fullmatch(r"/proc/\d+/cmdline", path):
                return b"/sbin/init\x00"
            if path in ("/proc/self/status", "/proc/version"):
                return (b"Linux version 3.10.14 (gcc version 4.8.3) #1 SMP\r\n"
                        if path == "/proc/version" else b"Name:\tbusybox\r\nPid:\t412\r\n")
            if (path.startswith(("/bin/", "/sbin/")) or path in ("/.s", "/proc/self/exe")
                    or raw_path in self.files or path in self.files):
                # Loaders read the first bytes of a system binary to learn the architecture.
                return ELF_HEADER
            return f"cat: can't open '{raw_path}': No such file or directory\r\n".encode()
        if name == "uname":
            if "-m" in argv:
                return b"armv7l\r\n"
            if "-a" in argv:
                return (f"Linux {cfg.hostname} 3.10.14 #1 SMP PREEMPT Mon Mar 2 2020 "
                        "armv7l GNU/Linux\r\n").encode()
            return b"Linux\r\n"
        if name == "nproc":
            return b"1\r\n"
        if name == "free":
            return (b"              total        used        free      shared     buffers\r\n"
                    b"Mem:         60744       41320       19424           0        3072\r\n")
        if name == "ps":
            return PS.encode()
        if name == "ls":
            return (b"bin   dev   etc   home  lib   mnt   proc  root  sbin  sys   tmp"
                    b"   usr   var\r\n")
        if name in ("id", "whoami"):
            return b"uid=0(root) gid=0(root)\r\n" if name == "id" else b"root\r\n"
        if name == "help":
            return b"Built-in commands:\r\n-------------------\r\n\t. : [ [[ cd echo exit\r\n"
        if name in APPLETS:
            return b""
        if argv[0].startswith(("./", "/tmp/", "/var/", "/dev/")):  # noqa: S108 - their paths
            return b""
        return f"-sh: {name}: not found\r\n".encode()

    def _busybox_help(self) -> bytes:
        return (f"BusyBox v{self.cfg.busybox_version} multi-call binary.\r\n"
                "Usage: busybox [function] [arguments]...\r\n\r\n").encode()


CPUINFO = ("processor\t: 0\r\nmodel name\t: ARMv7 Processor rev 5 (v7l)\r\nBogoMIPS\t: 1196.03\r\n"
           "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\r\n"
           "CPU implementer\t: 0x41\r\nCPU architecture: 7\r\nHardware\t: Generic DVR\r\n")
MOUNTS = ("rootfs / rootfs rw 0 0\r\n/dev/root / squashfs ro,relatime 0 0\r\n"
          "proc /proc proc rw,relatime 0 0\r\ntmpfs /tmp tmpfs rw,relatime 0 0\r\n"
          "tmpfs /var tmpfs rw,relatime 0 0\r\n")
PS = ("  PID USER       VSZ STAT COMMAND\r\n    1 root      1536 S    init\r\n"
      "  412 root      1540 S    telnetd\r\n  520 root     28392 S    /usr/bin/dvrapp\r\n")
# The first bytes of a 32-bit little-endian ARM ELF executable.
ELF_HEADER = (b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00"
              b"\x01\x00\x00\x00")


class Shells:
    def __init__(self, ports: Iterable[int], cfg: ShellConfig, pipeline: Pipeline,
                 host: str | None = None) -> None:
        self.ports = sorted(set(ports))
        self.cfg = cfg
        self.pipeline = pipeline
        self.host = host
        self.active = 0
        self.per_source: Counter[str] = Counter()
        self.servers: list[asyncio.Server] = []
        self.accepted = {(u, p) for u, p in cfg.accept}

    async def _readline(self, reader: asyncio.StreamReader, state: dict,
                        deadline: float) -> str | None:
        """The next line the client typed, without telnet commands; None when it left."""
        pending: bytearray = state["pending"]
        while True:
            for i, b in enumerate(pending):
                if b in (10, 13):
                    line = bytes(pending[:i]).replace(b"\x00", b"")
                    skip = i + 1
                    # CR LF and CR NUL end one line, not two.
                    if b == 13 and skip < len(pending) and pending[skip] in (10, 0):
                        skip += 1
                    elif b == 13 and skip == len(pending):
                        state["after_cr"] = True
                    del pending[:skip]
                    return line[:MAX_LINE].decode("latin-1")
            remaining = min(deadline - time.monotonic(), self.cfg.idle_timeout_s)
            if remaining <= 0:
                raise TimeoutError
            chunk = await asyncio.wait_for(reader.read(1024), remaining)
            if not chunk:
                return bytes(pending).decode("latin-1") if pending else None
            raw: bytearray = state["raw"]
            if len(raw) < self.cfg.max_input_bytes:
                raw += chunk[: self.cfg.max_input_bytes - len(raw)]
            clean = strip_telnet(chunk)
            if state.pop("after_cr", False) and clean[:1] in (b"\n", b"\x00"):
                clean = clean[1:]
            pending += clean
            if len(pending) > 4 * MAX_LINE:
                del pending[: len(pending) - 4 * MAX_LINE]

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        counters = self.pipeline.counters
        peer = writer.get_extra_info("peername") or ("?", 0)
        src_ip = str(peer[0]).removeprefix("::ffff:")
        src_port = int(peer[1])
        dst_port = int((writer.get_extra_info("sockname") or ("?", 0))[1])
        if (self.active >= self.cfg.max_connections
                or self.per_source[src_ip] >= self.cfg.max_per_source):
            counters["shell_refused_limit"] += 1
            writer.transport.abort()
            return
        self.active += 1
        self.per_source[src_ip] += 1
        started = time.monotonic()
        deadline = started + self.cfg.session_timeout_s
        session = Session(self.cfg)
        state: dict = {"pending": bytearray(), "raw": bytearray()}
        tries: list[tuple[str, str]] = []
        logged_in = False
        ended = "closed"
        try:
            writer.write(NEGOTIATION + f"\r\n{self.cfg.hostname} login: ".encode())
            await writer.drain()
            for attempt in range(3):
                user = await self._readline(reader, state, deadline)
                if user is None:
                    break
                writer.write(b"Password: ")
                await writer.drain()
                password = await self._readline(reader, state, deadline)
                if password is None:
                    break
                tries.append((user.strip(), password.strip()))
                if self._accept(user.strip(), password.strip(), attempt):
                    logged_in = True
                    break
                writer.write(f"\r\nLogin incorrect\r\n{self.cfg.hostname} login: ".encode())
                await writer.drain()
            if logged_in:
                state["raw"] = bytearray(state["pending"])  # keep only what happens in the shell
                writer.write(session.banner() + session.prompt)
                await writer.drain()
                while len(session.commands) < self.cfg.max_commands:
                    line = await self._readline(reader, state, deadline)
                    if line is None:
                        break
                    if line.strip() in ("exit", "logout", "quit"):
                        break
                    if not line.strip():
                        writer.write(session.prompt)
                        await writer.drain()
                        continue
                    at = int((time.monotonic() - started) * 1000)
                    writer.write(session.run_line(line, at) + session.prompt)
                    await writer.drain()
                else:
                    ended = "limit"
        except TimeoutError:
            ended = "timeout" if time.monotonic() >= deadline else "idle"
        except (ConnectionError, OSError):
            counters["shell_connection_errors"] += 1
        finally:
            self.active -= 1
            self.per_source[src_ip] -= 1
            if self.per_source[src_ip] <= 0:
                del self.per_source[src_ip]
            with contextlib.suppress(Exception):
                writer.transport.abort()
        self._record(src_ip, src_port, dst_port, tries, logged_in, session, bytes(state["raw"]),
                     ended,
                     time.monotonic() - started)

    def _accept(self, user: str, password: str, attempt: int) -> bool:
        if self.cfg.login == "any":
            return True
        if (user, password) in self.accepted:
            return True
        # Some bots test with a wrong password first, to spot honeypots that let anyone in;
        # "listed" lets in only the listed factory passwords, "third" also the third try.
        return self.cfg.login == "third" and attempt >= 2

    def _record(self, src_ip: str, src_port: int, dst_port: int,
                tries: list[tuple[str, str]], logged_in: bool, session: Session, raw: bytes,
                ended: str, duration: float) -> None:
        if not tries and not raw:
            kind = "connect"
            detail: dict = {"handler": "shell", "duration_ms": int(duration * 1000)}
        else:
            kind = "session"
            if self.cfg.capture_credentials:
                logins = [[u[:64], p[:64]] for u, p in tries]
            else:
                logins = [[u[:64], "[redacted]"] for u, _ in tries]
            detail = {
                "handler": "shell", "protocol": "telnet", "logins": logins,
                "logged_in": logged_in, "commands": session.commands,
                "downloads": session.downloads, "echo_bytes": session.echo_bytes,
                "times_ms": session.times_ms, "replies": session.replies,
                "ended": ended, "duration_ms": int(duration * 1000), "bytes": len(raw),
            }
            if session.elf:
                detail["elf"] = session.elf
            if raw:
                detail["text"] = printable(raw)
                detail["data_b64"] = base64.b64encode(raw).decode("ascii")
        self.pipeline.offer(Record(
            kind=kind, src_ip=src_ip, src_port=src_port, dst_port=dst_port, proto="tcp",
            sensor=self.pipeline.sensor, seq=self.pipeline.sequencer.next(), detail=detail))

    async def start(self) -> None:
        for port in self.ports:
            try:
                server = await asyncio.start_server(
                    self.handle, host=self.host, port=port, backlog=128, reuse_address=True,
                    family=socket.AF_UNSPEC)
            except OSError as exc:
                await self.stop()
                raise ShellError(f"cannot listen on port {port}: {exc.strerror or exc}") from exc
            self.servers.append(server)

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
        for server in self.servers:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), 2)
        self.servers.clear()

    async def run(self) -> None:
        await self.start()
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()
