#!/usr/bin/env python3
"""Command-line interface for ARES."""

import argparse
import logging
import sys
from pathlib import Path

from . import __version__

logger = logging.getLogger("ares")


def setup_logging(verbose: bool = False) -> None:
    """Configure logging for the application."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def cmd_start(args: argparse.Namespace) -> int:
    """Start the ARES server."""
    import uvicorn

    from .main import create_app

    app = create_app()
    logger.info("Starting ARES server on %s:%s", args.host, args.port)
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level="info",
        ssl_certfile=args.ssl_cert,
        ssl_keyfile=args.ssl_key,
    )
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Run a security scan."""
    from .discovery import Scanner

    setup_logging(args.verbose)
    scanner = Scanner(Path(args.path))
    results = scanner.scan()
    print(f"Found {len(results)} findings")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize a new ARES project."""
    project_dir = Path(args.dir)
    project_dir.mkdir(parents=True, exist_ok=True)

    (project_dir / ".ares").mkdir(exist_ok=True)
    (project_dir / ".ares" / "config.yaml").write_text(
        "project:\n  name: " + args.name + "\nscanning:\n  dast: true\n  sast: true\n  deps: true\n"
    )

    print(f"Initialized ARES project at {project_dir}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Main entry point for the ARES CLI."""
    parser = argparse.ArgumentParser(
        prog="ares",
        description="Autonomous Security Engineer - Security automation platform",
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"ARES {__version__}"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # start command
    start_parser = subparsers.add_parser("start", help="Start the ARES server")
    start_parser.add_argument("--host", default="127.0.0.1", help="Server host")
    start_parser.add_argument("--port", type=int, default=8170, help="Server port")
    start_parser.add_argument("--ssl-cert", help="SSL certificate file")
    start_parser.add_argument("--ssl-key", help="SSL key file")
    start_parser.set_defaults(func=cmd_start)

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("path", help="Path to scan")
    scan_parser.set_defaults(func=cmd_scan)

    # init command
    init_parser = subparsers.add_parser("init", help="Initialize a new ARES project")
    init_parser.add_argument("--dir", default=".", help="Project directory")
    init_parser.add_argument("--name", default="new-project", help="Project name")
    init_parser.set_defaults(func=cmd_init)

    args = parser.parse_args(argv)

    setup_logging(args.verbose)

    if args.command is None:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())