"""``flensburg-console`` command line."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import sys
from collections.abc import Sequence

from .. import __version__
from ..config import ConfigError
from .config import load_console_config


def _check(path: str) -> int:
    try:
        cfg = load_console_config(path)
    except ConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    print(f"configuration OK: {path}")
    for a in cfg.antennas:
        auth = "mutual TLS" if a.client_cert else "token"
        print(f"  antenna     {a.name}: {a.url} ({auth}, records {a.records})")
    geo = "off" if not cfg.geo.enabled else (str(cfg.geo.path) if cfg.geo.path
                                              else f"download {cfg.geo.download}")
    print(f"  geolocation {geo}")
    print(f"  ioc feeds   {', '.join(f.name for f in cfg.ioc.all_feeds()) or '-'}")
    print(f"  research    {'on' if cfg.research.enabled else 'off'}, "
          f"internetdb lookups {'on' if cfg.lookup.internetdb else 'off'}")
    history = (f"{cfg.history.hours} h, max {cfg.history.max_mb} MB" if cfg.history.enabled
               else "memory only")
    print(f"  history     {history}; alerts {'on' if cfg.alerts.enabled else 'off'}")
    auth = "basic auth" if cfg.web.users_file else "none (use a reverse proxy)"
    print(f"  web         http://{cfg.web.host}:{cfg.web.port}, login {auth}")
    return 0


def _run(path: str) -> int:
    from .app import Console

    try:
        cfg = load_console_config(path)
        console = Console(cfg)
    except (ConfigError, OSError, ValueError) as exc:
        print(f"cannot start: {exc}", file=sys.stderr)
        return 2
    asyncio.run(console.run())
    return 0


def _hash_password() -> int:
    from .web import hash_password

    first = getpass.getpass("password: ")
    if len(first) < 12:
        print("use at least 12 characters", file=sys.stderr)
        return 2
    if getpass.getpass("again: ") != first:
        print("the passwords differ", file=sys.stderr)
        return 2
    print(hash_password(first))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="flensburg-console", description="Live view of one or more flensburg antennas."
    )
    parser.add_argument("--version", action="version", version=f"flensburg-console {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check-config", help="validate console.yaml and summarise it")
    check.add_argument("path")
    run = sub.add_parser("run", help="run the console")
    run.add_argument("path")
    sub.add_parser("hash-password", help="print a line for web.users_file (after 'user:')")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.command == "check-config":
        return _check(args.path)
    if args.command == "run":
        return _run(args.path)
    return _hash_password()


if __name__ == "__main__":
    sys.exit(main())
