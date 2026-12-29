import argparse
import json
import math
import os
import sys

from shieldwall import __version__
from shieldwall.config import load_config, serve_settings
from shieldwall.render import color_enabled, render_text
from shieldwall.report import collect_report
from shieldwall.runner import Runner
from shieldwall.serve import LoopbackRefusal, ensure_loopback, serve_blocking


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shieldwall",
        description="One-screen read-only Linux security dashboard",
    )
    parser.add_argument("--version", action="version", version=f"shieldwall {__version__}")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--config", help="path to config.toml")
    parser.add_argument("--secrets-path", help="path to scan for secrets")
    parser.add_argument("--timeout", type=float, default=5.0, help="collector timeout seconds")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="serve a localhost HTML page and /api/plates")
    serve.add_argument("--host", default=None, help="loopback bind address")
    serve.add_argument("--port", type=int, default=None, help="bind port")
    return parser


def _silence_stdout() -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def main(argv=None, runner=None, proc_reader=None, log_reader=None, which=None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 1
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("shieldwall: timeout must be positive", file=sys.stderr)
        return 2
    try:
        config = load_config(args.config)
    except FileNotFoundError as exc:
        print(f"shieldwall: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"shieldwall: config error: {exc}", file=sys.stderr)
        return 2
    if args.secrets_path:
        section = config.get("secrets")
        if not isinstance(section, dict):
            section = {}
            config["secrets"] = section
        section["path"] = args.secrets_path
    active = runner if runner is not None else Runner(timeout=args.timeout)
    try:
        if args.command == "serve":
            try:
                host, port = serve_settings(config)
            except (TypeError, ValueError) as exc:
                print(f"shieldwall: {exc}", file=sys.stderr)
                return 2
            if args.host is not None:
                host = args.host
            if args.port is not None:
                port = args.port
            if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
                print("shieldwall: port out of range", file=sys.stderr)
                return 2
            ensure_loopback(host)
            try:
                serve_blocking(
                    host,
                    port,
                    lambda: collect_report(
                        config,
                        active,
                        proc_reader=proc_reader,
                        log_reader=log_reader,
                        which=which,
                    ).to_dict(),
                )
            except OSError as exc:
                print(f"shieldwall: {exc}", file=sys.stderr)
                return 2
            return 0
        report = collect_report(
            config,
            active,
            proc_reader=proc_reader,
            log_reader=log_reader,
            which=which,
        )
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(render_text(report, color=color_enabled(args.no_color)))
        return 0
    except LoopbackRefusal as exc:
        print(f"shieldwall: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        _silence_stdout()
        return 0


def console_main() -> None:
    raise SystemExit(main())
