"""Start the sensor: capture, archive, feed, writers and statistics, until a signal stops it."""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys
import time

from . import __version__
from .archive import Archive
from .config import Config, HandlerKind, Mode, exposed_services
from .feed import Feed, FeedError, build_ssl_context, load_tokens
from .listener import ListenerError, Listeners
from .opencanary import LogFollower
from .pipeline import FileSink, Pipeline, Sink, StreamSink
from .push import Pusher, PushError
from .recent import RecentRecords
from .records import Sequencer
from .shell import ShellError, Shells
from .sniffer import CaptureError, SynSniffer
from .summary import ScannerTable, Summarizer
from .tarpit import TarpitError, Tarpits, styles_from_rules

RETENTION_INTERVAL_S = 60


class StartupError(Exception):
    """The sensor cannot start with this configuration on this host."""


def _log(event: str, **fields: object) -> None:
    sys.stderr.write(json.dumps({"event": event, **fields}, separators=(",", ":")) + "\n")
    sys.stderr.flush()


def build_debug_sinks(cfg: Config) -> list[Sink]:
    sinks: list[Sink] = []
    if cfg.debug_output.stdout:
        sinks.append(StreamSink(sys.stdout))
    if cfg.debug_output.file is not None:
        try:
            sinks.append(FileSink(cfg.debug_output.file, cfg.debug_output.file_max_bytes))
        except OSError as exc:
            raise StartupError(f"cannot open {cfg.debug_output.file}: {exc.strerror}") from exc
    return sinks


def open_archive(cfg: Config) -> Archive:
    try:
        return Archive(cfg.archive.path, cfg.archive.retention_days, cfg.archive.max_bytes)
    except OSError as exc:
        raise StartupError(f"cannot use the archive at {cfg.archive.path}: "
                           f"{exc.strerror or exc}") from exc


async def _retention(archive: Archive, pipeline: Pipeline) -> None:
    while True:
        await asyncio.sleep(RETENTION_INTERVAL_S)
        removed = archive.enforce_retention()
        if removed:
            pipeline.counters["archive_segments_removed"] += removed


async def _rebuild_scanners(scanners: ScannerTable, archive: Archive,
                            pipeline: Pipeline) -> None:
    """Refill the scanner list from the archived summaries, off the event loop."""
    previous = ScannerTable()
    loaded = await asyncio.to_thread(previous.rebuild, archive, time.time())
    scanners.merge(previous)
    pipeline.counters["scanners_loaded_from_archive"] += loaded
    await asyncio.Event().wait()


async def run(cfg: Config) -> None:
    archive = open_archive(cfg)
    sinks: list[Sink] = [archive, *build_debug_sinks(cfg)]
    pipeline = Pipeline(cfg.sensor.name, cfg.budget.queue_max, sinks,
                        Sequencer(archive.next_seq), write_raw=cfg.mode is not Mode.SUMMARY)
    scanners = ScannerTable()
    summarizer = Summarizer(pipeline, cfg.summary.window_s, cfg.summary.max_sources,
                            cfg.summary.max_ports, scanners, emit=cfg.mode is not Mode.RAW)
    pipeline.observers.append(summarizer.observe)
    sniffer = SynSniffer(pipeline, cfg.ports.exclude, exposed_services(cfg), udp=cfg.udp,
                         icmp=cfg.icmp)

    follower = None
    if cfg.opencanary.enabled:
        follower = LogFollower(cfg.opencanary.log_path, cfg.archive.path / "opencanary.state",
                               pipeline, cfg.opencanary.capture_credentials,
                               cfg.opencanary.stale_after_s)

    pusher = None
    if cfg.push.enabled:
        try:
            pusher = Pusher(cfg.push, archive, pipeline, cfg.archive.path / "push.state")
        except PushError as exc:
            archive.close()
            raise StartupError(str(exc)) from exc

    feed_task = None
    if cfg.feed.enabled:
        try:
            tokens = load_tokens(cfg.feed.tokens_file) if cfg.feed.tokens_file else None
            ssl_context = build_ssl_context(cfg.feed)
        except FeedError as exc:
            archive.close()
            raise StartupError(str(exc)) from exc
        recent = RecentRecords(cfg.feed.stream_buffer)
        pipeline.on_written.append(recent.add)
        feed = Feed(cfg.feed, archive, pipeline, tokens, opencanary=follower, scanners=scanners,
                    push=pusher, recent=recent, services=exposed_services(cfg))
        feed_task = asyncio.create_task(feed.serve(ssl_context), name="feed")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    tasks = [
        asyncio.create_task(sniffer.run(cfg.sensor.interface), name="sniffer"),
        asyncio.create_task(pipeline.run_writer(), name="writer"),
        asyncio.create_task(_retention(archive, pipeline), name="retention"),
        asyncio.create_task(summarizer.run(), name="summaries"),
        asyncio.create_task(_rebuild_scanners(scanners, archive, pipeline), name="rebuild"),
    ]
    if feed_task is not None:
        tasks.append(feed_task)
    listener_ports = [port for rule in cfg.ports.rules if rule.handler is HandlerKind.LISTENER
                      for port in rule.ports]
    if follower is not None:
        tasks.append(asyncio.create_task(follower.run(), name="opencanary"))
    if pusher is not None:
        tasks.append(asyncio.create_task(pusher.run(), name="push"))
    tarpit_styles = styles_from_rules(cfg.ports.rules)
    if tarpit_styles:
        tarpits = Tarpits(tarpit_styles, cfg.tarpit, pipeline)
        tasks.append(asyncio.create_task(tarpits.run(), name="tarpits"))
    if listener_ports:
        listeners = Listeners(listener_ports, cfg.listener, pipeline)
        tasks.append(asyncio.create_task(listeners.run(), name="listeners"))
    shell_ports = [port for rule in cfg.ports.rules if rule.handler is HandlerKind.SHELL
                   for port in rule.ports]
    if shell_ports:
        shells = Shells(shell_ports, cfg.shell, pipeline)
        tasks.append(asyncio.create_task(shells.run(), name="shells"))
    if cfg.budget.stats_interval_s:
        tasks.append(asyncio.create_task(pipeline.run_stats(cfg.budget.stats_interval_s),
                                         name="stats"))
    stopper = asyncio.create_task(stop.wait(), name="stop")

    _log("start", version=__version__, sensor=cfg.sensor.name, interface=cfg.sensor.interface,
         next_seq=archive.next_seq, listener_ports=len(listener_ports),
         tarpit_ports=len(tarpit_styles), shell_ports=len(shell_ports),
         passwords_kept=[name for name, on in (
             ("listener", cfg.listener.capture_credentials),
             ("opencanary", cfg.opencanary.capture_credentials),
             ("shell", cfg.shell.capture_credentials)) if on],
         mode=cfg.mode.value,
         feed=f"{cfg.feed.host}:{cfg.feed.port}" if cfg.feed.enabled else None)
    try:
        done, _ = await asyncio.wait([*tasks, stopper], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task is not stopper and task.exception() is not None:
                exc = task.exception()
                if isinstance(exc, CaptureError | FeedError | ListenerError | TarpitError
                              | ShellError):
                    raise StartupError(str(exc)) from exc
                raise exc
    finally:
        for task in [*tasks, stopper]:
            task.cancel()
        await asyncio.gather(*tasks, stopper, return_exceptions=True)
        # Write what is still queued, then close the files.
        pipeline.drain()
        if summarizer.emit:
            summarizer.close_window()  # the partial window is not lost at shutdown
            pipeline.drain()
        pipeline.close()
        sys.stderr.write(pipeline.stats_line() + "\n")
        _log("stop")
