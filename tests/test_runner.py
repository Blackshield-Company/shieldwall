import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path

from shieldwall.runner import Runner, access_denied


class RunnerTests(unittest.TestCase):
    def test_missing_binary(self):
        result = Runner(timeout=2).run(["shieldwall-missing-bin-xyz"])
        self.assertTrue(result.not_found)
        self.assertIsNone(result.returncode)

    def test_timeout(self):
        result = Runner(timeout=0.4).run(["python3", "-c", "import time; time.sleep(3)"])
        self.assertTrue(result.timed_out)

    def test_no_shell_expansion(self):
        result = Runner(timeout=2).run(
            ["python3", "-c", "import sys; print(sys.argv[1])", "a; echo injected"]
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("a; echo injected", result.stdout)
        self.assertNotIn("injected", result.stdout.replace("a; echo injected", ""))

    def test_non_finite_or_non_positive_timeout_rejected(self):
        for bad in (0, -1, float("nan"), float("inf"), float("-inf"), True, "1"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                Runner(timeout=bad)
        runner = Runner(timeout=1)
        for bad in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError, msg=repr(bad)):
                runner.run(["true"], timeout=bad)

    def test_timeout_kills_child_processes_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "grandchild-ran"
            child = Path(tmp) / "child.py"
            child.write_text(
                "import time\n"
                "time.sleep(0.8)\n"
                f"open({str(marker)!r}, 'w').write('x')\n",
                encoding="utf-8",
            )
            spawner = Path(tmp) / "spawner.py"
            spawner.write_text(
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, {str(child)!r}])\n"
                "time.sleep(10)\n",
                encoding="utf-8",
            )
            started = time.monotonic()
            result = Runner(timeout=0.25).run(["python3", str(spawner)])
            self.assertTrue(result.timed_out)
            self.assertLess(time.monotonic() - started, 2.0)
            time.sleep(0.8)
            self.assertFalse(marker.exists(), "grandchild survived collector timeout")

    def test_timeout_keeps_partial_stdout(self):
        code = "import sys, time; print('partial'); sys.stdout.flush(); time.sleep(10)"
        result = Runner(timeout=0.4).run(["python3", "-c", code])
        self.assertTrue(result.timed_out)
        self.assertIn("partial", result.stdout)

    def test_timeout_does_not_hang_on_grandchild_holding_pipes(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            child_code = (
                "import os, subprocess, sys, time\n"
                "kw = {'start_new_session': True} if hasattr(os, 'setsid') else {}\n"
                f"gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4)'], "
                f"stdout=sys.stdout, stderr=sys.stderr, **kw)\n"
                f"with open({str(pid_file)!r}, 'w', encoding='utf-8') as fh:\n"
                "    fh.write(str(gc.pid))\n"
                "print('before-timeout', flush=True)\n"
                "time.sleep(10)\n"
            )
            started = time.monotonic()
            try:
                result = Runner(timeout=0.8).run([sys.executable, "-c", child_code])
                elapsed = time.monotonic() - started
            finally:
                try:
                    pid = int(pid_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pid = None
                if pid is not None:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
            self.assertTrue(result.timed_out)
            self.assertLess(elapsed, 3.0)
            self.assertIn("before-timeout", result.stdout)

    def test_exec_format_error_does_not_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "broken-tool"
            script.write_bytes(b"\x7fELF broken not executable format\n")
            script.chmod(0o755)
            result = Runner(timeout=2).run([str(script)])
            self.assertFalse(result.not_found)
            self.assertFalse(result.timed_out)
            self.assertEqual(result.returncode, 126)
            self.assertTrue(result.stderr)
            self.assertFalse(access_denied(result))

    def test_locale_is_c_and_bad_utf8_replaced(self):
        code = "import os, sys; sys.stdout.buffer.write(b'\\xff\\n'); sys.stdout.flush(); print(os.environ.get('LC_ALL'))"
        result = Runner(timeout=2).run(["python3", "-c", code])
        self.assertEqual(result.returncode, 0)
        self.assertIn("\nC\n", result.stdout)


if __name__ == "__main__":
    unittest.main()
