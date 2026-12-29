import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from shieldwall.cli import console_main, main
from tests.fakes import FakeRunner, missing_log


class CliParseAndConfigTests(unittest.TestCase):
    def test_version_and_help_return_zero(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--version"]), 0)
        self.assertEqual(out.getvalue(), "shieldwall 0.1.0\n")

        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--help"]), 0)
        self.assertIn("--json", out.getvalue())
        self.assertIn("serve", out.getvalue())

    def test_argparse_errors_return_two(self):
        for argv in (["--bogus"], ["--timeout", "abc"], ["serve", "--port", "abc"]):
            err = io.StringIO()
            with self.subTest(argv=argv), redirect_stderr(err), redirect_stdout(io.StringIO()):
                self.assertEqual(main(argv), 2)
            self.assertIn("usage:", err.getvalue())

    def test_default_runner_constructed_with_cli_timeout(self):
        fake = FakeRunner({})
        with tempfile.TemporaryDirectory() as tmp, patch("shieldwall.cli.Runner", return_value=fake) as cls:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    ["--json", "--timeout", "0.25", "--secrets-path", tmp],
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _n: None,
                )
        self.assertEqual(code, 0)
        cls.assert_called_once_with(timeout=0.25)
        json.loads(out.getvalue())

    def test_config_errors_print_context_and_return_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "absent.toml")
            directory = Path(tmp) / "adir"
            directory.mkdir()
            bad_toml = Path(tmp) / "bad.toml"
            bad_toml.write_text("ports = [unclosed", encoding="utf-8")

            for path, fragment in (
                (missing, "config not found"),
                (str(directory), "config not found"),
                (str(bad_toml), "config error"),
            ):
                err = io.StringIO()
                with self.subTest(path=path), redirect_stderr(err), redirect_stdout(io.StringIO()):
                    code = main(["--config", path], runner=FakeRunner({}))
                self.assertEqual(code, 2)
                self.assertIn("shieldwall:", err.getvalue())
                self.assertIn(fragment, err.getvalue())

    def test_module_entry_point_offline(self):
        root = Path(__file__).resolve().parents[1]
        res = subprocess.run(
            [sys.executable, "-m", "shieldwall", "--version"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "shieldwall 0.1.0")

        res = subprocess.run(
            [sys.executable, "-m", "shieldwall", "--timeout", "0"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("timeout", res.stderr)

    def test_console_main_raises_system_exit(self):
        with patch("shieldwall.cli.main", return_value=7):
            with self.assertRaises(SystemExit) as ctx:
                console_main()
        self.assertEqual(ctx.exception.code, 7)


class CliServeAndOutputTests(unittest.TestCase):
    def test_serve_cli_overrides_config_and_provider_uses_collectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('[serve]\nhost = "0.0.0.0"\nport = 9000\n', encoding="utf-8")
            with patch("shieldwall.cli.serve_blocking") as serve:
                code = main(
                    [
                        "--config",
                        str(cfg),
                        "--secrets-path",
                        tmp,
                        "serve",
                        "--host",
                        "localhost",
                        "--port",
                        "0",
                    ],
                    runner=FakeRunner({}),
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _n: None,
                )
            self.assertEqual(code, 0)
            serve.assert_called_once()
            host, port, provider = serve.call_args.args
            self.assertEqual((host, port), ("localhost", 0))
            data = provider()
            self.assertEqual(len(data["plates"]), 5)
            secrets = next(p for p in data["plates"] if p["name"] == "secrets")
            self.assertEqual(secrets["status"], "intact")

    def test_serve_uses_config_port_and_validates_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('[serve]\nport = 12345\n', encoding="utf-8")
            with patch("shieldwall.cli.serve_blocking") as serve:
                self.assertEqual(main(["--config", str(cfg), "serve"], runner=FakeRunner({})), 0)
            self.assertEqual(serve.call_args.args[:2], ("127.0.0.1", 12345))

        for port in ("-1", "65536"):
            err = io.StringIO()
            with patch("shieldwall.cli.serve_blocking") as serve, redirect_stderr(err):
                code = main(["serve", "--port", port], runner=FakeRunner({}))
            self.assertEqual(code, 2)
            self.assertIn("port out of range", err.getvalue())
            serve.assert_not_called()

        for port in ("0", "65535"):
            with patch("shieldwall.cli.serve_blocking") as serve:
                self.assertEqual(main(["serve", "--port", port], runner=FakeRunner({})), 0)
            self.assertEqual(serve.call_args.args[1], int(port))

    def test_serve_config_host_type_error_and_runtime_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text("[serve]\nhost = 123\n", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--config", str(cfg), "serve"], runner=FakeRunner({}))
            self.assertEqual(code, 2)
            self.assertIn("serve host must be a string", err.getvalue())

        err = io.StringIO()
        with patch("shieldwall.cli.serve_blocking", side_effect=OSError("bind failed")), redirect_stderr(err):
            self.assertEqual(main(["serve", "--port", "8787"], runner=FakeRunner({})), 2)
        self.assertIn("bind failed", err.getvalue())

        with patch("shieldwall.cli.serve_blocking", side_effect=KeyboardInterrupt()):
            self.assertEqual(main(["serve"], runner=FakeRunner({})), 130)

    def test_keyboard_interrupt_and_broken_pipe_during_report(self):
        with patch("shieldwall.cli.collect_report", side_effect=KeyboardInterrupt()):
            self.assertEqual(main(["--json"], runner=FakeRunner({})), 130)

        with patch("shieldwall.cli.render_text", side_effect=BrokenPipeError()), \
            patch("shieldwall.cli._silence_stdout") as silence:
            code = main(["--no-color"], runner=FakeRunner({}))
        self.assertEqual(code, 0)
        silence.assert_called_once_with()
