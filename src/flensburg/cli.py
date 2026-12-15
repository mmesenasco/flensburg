"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import SCHEMA_VERSION, __version__
from .config import ConfigError, _fmt_ports, exposed_services, load_config


def _check_config(path: str) -> int:
    try:
        cfg = load_config(path)
    except ConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2

    by_kind = exposed_services(cfg)

    print(f"configuration OK: {path}")
    print(f"  sensor      {cfg.sensor.name} on {cfg.sensor.interface}, mode {cfg.mode.value}")
    print(f"  excluded    {_fmt_ports(cfg.ports.exclude) or '-'}")
    for label in sorted(by_kind):
        print(f"  {label:<20}{_fmt_ports(sorted(by_kind[label]))}")
    print("  other ports SYN only")
    udp = (_fmt_ports(cfg.udp.ports) or "all ports") if cfg.udp.enabled else "off"
    print(f"  udp         {udp}")
    print(f"  icmp        {'recorded' if cfg.icmp.enabled else 'off'}")
    if cfg.feed.enabled:
        auth = []
        if cfg.feed.client_ca:
            auth.append("mutual TLS")
        if cfg.feed.tokens_file:
            auth.append("token")
        print(f"  feed        https://{cfg.feed.host}:{cfg.feed.port} ({' + '.join(auth)})")
    kept = [name for name, on in (("listener", cfg.listener.capture_credentials),
                                  ("opencanary", cfg.opencanary.capture_credentials),
                                  ("shell", cfg.shell.capture_credentials)) if on]
    print(f"  passwords   kept by {', '.join(kept)}" if kept else "  passwords   redacted")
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


def _replay(args) -> int:
    import asyncio
    import json
    from pathlib import Path

    from .push import PushError, client_ssl_context, read_token, replay

    if not args.url.startswith("https://"):
        print("url must use https://", file=sys.stderr)
        return 2
    if args.speed == "max":
        speed = None
    else:
        try:
            speed = float(args.speed)
        except ValueError:
            speed = 0.0
        if not 0 < speed <= 100_000:
            print("--speed must be a positive number or 'max'", file=sys.stderr)
            return 2
    if not 1 <= args.batch <= 50_000 or not 1 <= args.loops <= 10_000:
        print("--batch must be 1-50000 and --loops 1-10000", file=sys.stderr)
        return 2
    if bool(args.cert) != bool(args.key):
        print("--cert and --key go together", file=sys.stderr)
        return 2
    path = Path(args.file)
    if not path.is_file():
        print(f"cannot read {path}", file=sys.stderr)
        return 2
    try:
        token = read_token(Path(args.token_file)) if args.token_file else None
        ctx = client_ssl_context(Path(args.ca_file) if args.ca_file else None,
                                 Path(args.cert) if args.cert else None,
                                 Path(args.key) if args.key else None)
    except PushError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    report = asyncio.run(replay(path, args.url, speed, args.batch, args.loops, token, ctx))
    print(json.dumps(report.as_dict(), indent=2))
    return 0 if report.failed_batches == 0 else 1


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

    rp = sub.add_parser("replay", help="send a recorded JSON Lines file to an HTTPS endpoint "
                                       "(load tests)")
    rp.add_argument("file", help="JSON Lines file of records, e.g. saved from /v1/records")
    rp.add_argument("url", help="https:// endpoint that accepts POSTed JSON Lines")
    rp.add_argument("--speed", default="1",
                    help="multiple of the original pace (e.g. 10), or 'max' (default 1)")
    rp.add_argument("--batch", type=int, default=500, help="records per request (default 500)")
    rp.add_argument("--loops", type=int, default=1, help="send the file this many times")
    rp.add_argument("--token-file", help="file with a bearer token")
    rp.add_argument("--ca-file", help="CA that signs the receiver's certificate")
    rp.add_argument("--cert", help="client certificate (mutual TLS)")
    rp.add_argument("--key", help="client key (mutual TLS)")

    run = sub.add_parser("run", help="start the sensor")
    run.add_argument("path", help="path to flensburg.yaml")

    args = parser.parse_args(argv)
    if args.command == "check-config":
        return _check_config(args.path)
    if args.command == "run":
        return _run(args.path)
    if args.command == "opencanary-config":
        return _opencanary_config(args.path)
    if args.command == "replay":
        return _replay(args)
    parser.error(f"unknown command {args.command!r}")
    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
