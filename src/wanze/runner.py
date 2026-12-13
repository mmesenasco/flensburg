"""Start the sensor: capture, writers and statistics, until a signal stops it."""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys

from . import __version__
from .config import Config
from .pipeline import FileSink, Pipeline, Sink, StreamSink
from .sniffer import CaptureError, SynSniffer


class StartupError(Exception):
    """The sensor cannot start with this configuration on this host."""


def _log(event: str, **fields: object) -> None:
    sys.stderr.write(json.dumps({"event": event, **fields}, separators=(",", ":")) + "\n")
    sys.stderr.flush()


def build_sinks(cfg: Config) -> list[Sink]:
    sinks: list[Sink] = []
    if cfg.debug_output.stdout:
        sinks.append(StreamSink(sys.stdout))
    if cfg.debug_output.file is not None:
        try:
            sinks.append(FileSink(cfg.debug_output.file, cfg.debug_output.file_max_bytes))
        except OSError as exc:
            raise StartupError(f"cannot open {cfg.debug_output.file}: {exc.strerror}") from exc
    return sinks


async def run(cfg: Config) -> None:
    sinks = build_sinks(cfg)
    if not sinks:
        # The feed and push arrive in later releases; until then local output is the only one.
        raise StartupError(
            "this version writes records only to debug_output: "
            "set debug_output.stdout or debug_output.file"
        )
    pipeline = Pipeline(cfg.sensor.name, cfg.budget.queue_max, sinks)
    sniffer = SynSniffer(pipeline, cfg.ports.exclude)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    tasks = [
        asyncio.create_task(sniffer.run(cfg.sensor.interface), name="sniffer"),
        asyncio.create_task(pipeline.run_writer(), name="writer"),
    ]
    if cfg.budget.stats_interval_s:
        tasks.append(asyncio.create_task(pipeline.run_stats(cfg.budget.stats_interval_s),
                                         name="stats"))
    stopper = asyncio.create_task(stop.wait(), name="stop")

    _log("start", version=__version__, sensor=cfg.sensor.name, interface=cfg.sensor.interface)
    try:
        done, _ = await asyncio.wait([*tasks, stopper], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task is not stopper and task.exception() is not None:
                exc = task.exception()
                if isinstance(exc, CaptureError):
                    raise StartupError(str(exc)) from exc
                raise exc
    finally:
        for task in [*tasks, stopper]:
            task.cancel()
        await asyncio.gather(*tasks, stopper, return_exceptions=True)
        # Write what is still queued, then close the files.
        while not pipeline.queue.empty():
            line = pipeline.queue.get_nowait().to_json()
            for sink in pipeline.sinks:
                sink.write(line)
            pipeline.counters["written"] += 1
        pipeline.close()
        sys.stderr.write(pipeline.stats_line() + "\n")
        _log("stop")
