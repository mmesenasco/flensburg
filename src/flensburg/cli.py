"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import SCHEMA_VERSION, __version__
from .config import ConfigError, HandlerKind, _fmt_ports, load_config


def _check_config(path: str) -> int:
    try:
        cfg = load_config(path)
    except ConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2

    by_kind: dict[str, list[int]] = {}
    for rule in cfg.ports.rules:
        label = rule.handler.value
        if rule.handler is HandlerKind.TARPIT and rule.style:
            label = f"tarpit/{rule.style.value}"
        elif rule.handler is HandlerKind.OPENCANARY and rule.module:
            label = f"opencanary/{rule.module}"
        by_kind.setdefault(label, []).extend(rule.ports)

    print(f"configuration OK: {path}")
    print(f"  sensor      {cfg.sensor.name} on {cfg.sensor.interface}, mode {cfg.mode.value}")
    print(f"  excluded    {_fmt_ports(cfg.ports.exclude) or '-'}")
    for label in sorted(by_kind):
        print(f"  {label:<20}{_fmt_ports(sorted(by_kind[label]))}")
    print("  other ports SYN only")
    udp = _fmt_ports(cfg.udp.ports) if cfg.udp.enabled else "off"
    print(f"  udp         {udp}")
    if cfg.feed.enabled:
        auth = []
        if cfg.feed.client_ca:
            auth.append("mutual TLS")
        if cfg.feed.tokens_file:
            auth.append("token")
        print(f"  feed        https://{cfg.feed.host}:{cfg.feed.port} ({' + '.join(auth)})")
    print(f"  push        {'on' if cfg.push.enabled else 'off'}")
    print(f"  archive     {cfg.archive.retention_days} days, max {cfg.archive.max_bytes} bytes")
    print(f"  budget      {cfg.budget.memory_mb} MB")
    return 0


def _opencanary_config(path: str) -> int:
    import json

    from .opencanary import build_config

    try:
        cfg = load_config(path)
    except ConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    if not cfg.opencanary.enabled:
        print("opencanary.enabled is false in this configuration", file=sys.stderr)
        return 2
    print(json.dumps(build_config(cfg), indent=2))
    return 0


def _run(path: str) -> int:
    import asyncio

    from .runner import StartupError, run

    try:
        cfg = load_config(path)
    except ConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(run(cfg))
    except StartupError as exc:
        print(f"cannot start: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="flensburg", description="Listen to Internet background noise on unused ports."
    )
    parser.add_argument("--version", action="version",
                        version=f"flensburg {__version__} ({SCHEMA_VERSION})")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check-config", help="validate a configuration file and summarise it")
    check.add_argument("path", help="path to flensburg.yaml")

    canary = sub.add_parser("opencanary-config",
                            help="print the OpenCanary configuration matching flensburg.yaml")
    canary.add_argument("path", help="path to flensburg.yaml")

    run = sub.add_parser("run", help="start the sensor")
    run.add_argument("path", help="path to flensburg.yaml")

    args = parser.parse_args(argv)
    if args.command == "check-config":
        return _check_config(args.path)
    if args.command == "run":
        return _run(args.path)
    if args.command == "opencanary-config":
        return _opencanary_config(args.path)
    parser.error(f"unknown command {args.command!r}")
    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
