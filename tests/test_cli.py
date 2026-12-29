import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from shieldwall.cli import main
from shieldwall.model import DISCLAIMER, PLATE_NAMES
from tests.fakes import FakeRunner, missing_log


class CLITests(unittest.TestCase):
    def test_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    ["--json", "--secrets-path", tmp, "--no-color"],
                    runner=FakeRunner({}),
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _name: None,
                )
            self.assertEqual(code, 0)
            data = json.loads(out.getvalue())
            self.assertEqual([plate["name"] for plate in data["plates"]], list(PLATE_NAMES))
            self.assertEqual(data["disclaimer"], DISCLAIMER)
            self.assertTrue(data["read_only"])
            self.assertEqual(data["plates"][4]["status"], "intact")
            for plate in data["plates"][:4]:
                self.assertEqual(plate["status"], "unknown")
                self.assertNotEqual(plate["status"], "intact")

    def test_serve_refuses_non_loopback_host(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["serve", "--host", "0.0.0.0", "--port", "9"], runner=FakeRunner({}))
        self.assertEqual(code, 2)
        self.assertIn("refusing non-loopback", err.getvalue())

    def test_serve_refuses_config_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('[serve]\nhost = "192.0.2.10"\nport = 8787\n', encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--config", str(path), "serve"], runner=FakeRunner({}))
            self.assertEqual(code, 2)
            self.assertIn("refusing non-loopback", err.getvalue())

    def test_text_no_color_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    ["--no-color", "--secrets-path", tmp],
                    runner=FakeRunner({}),
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _name: None,
                )
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertNotIn("\033", text)
            self.assertIn(DISCLAIMER, text)
            self.assertIn("SHIELDWALL", text)

    def test_invalid_timeout_values_exit_two(self):
        for value in ("nan", "inf", "-inf", "0", "-1"):
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--timeout", value], runner=FakeRunner({}))
            self.assertEqual(code, 2, value)
            self.assertIn("timeout", err.getvalue())

    def test_bad_config_sections_become_unknown_plates(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('[ssh]\nlast_n = "abc"\n[ports]\nallow = "22"\n', encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    ["--json", "--config", str(cfg), "--secrets-path", tmp],
                    runner=FakeRunner({}),
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _name: None,
                )
            self.assertEqual(code, 0)
            plates = {p["name"]: p["status"] for p in json.loads(out.getvalue())["plates"]}
            self.assertEqual(plates["ssh"], "unknown")
            self.assertEqual(plates["ports"], "unknown")
            self.assertEqual(plates["secrets"], "intact")

    def test_secrets_path_flag_overrides_non_table_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('secrets = "oops"\n', encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    ["--json", "--config", str(cfg), "--secrets-path", tmp],
                    runner=FakeRunner({}),
                    proc_reader=lambda: {},
                    log_reader=missing_log,
                    which=lambda _name: None,
                )
            self.assertEqual(code, 0)
            plates = {p["name"]: p["status"] for p in json.loads(out.getvalue())["plates"]}
            self.assertEqual(plates["secrets"], "intact")

    def test_serve_bad_config_port_exits_two(self):
        for body in ('[serve]\nport = "abc"\n', "[serve]\nport = true\n", "[serve]\nport = 99999\n"):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = Path(tmp) / "config.toml"
                cfg.write_text(body, encoding="utf-8")
                err = io.StringIO()
                with redirect_stderr(err):
                    code = main(["--config", str(cfg), "serve"], runner=FakeRunner({}))
                self.assertEqual(code, 2, body)
                self.assertIn("shieldwall:", err.getvalue())

    def test_serve_bind_failure_exits_two(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["serve", "--port", str(port)], runner=FakeRunner({}))
        self.assertEqual(code, 2)
        self.assertIn("shieldwall:", err.getvalue())

    def test_broken_pipe_silences_stdout_and_returns_zero(self):
        read_fd, write_fd = os.pipe()
        os.close(read_fd)

        class BrokenStdout:
            def write(self, _text):
                raise BrokenPipeError()

            def flush(self):
                raise BrokenPipeError()

            def isatty(self):
                return False

            def fileno(self):
                return write_fd

        try:
            with patch("sys.stdout", BrokenStdout()):
                code = main(["--json"], runner=FakeRunner({}))
            self.assertEqual(code, 0)
            # After dup2 to devnull, writing to the same fd must not raise EPIPE.
            os.write(write_fd, b"")
        finally:
            os.close(write_fd)
