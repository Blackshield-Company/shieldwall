import subprocess
import unittest
from unittest.mock import Mock, patch

from shieldwall.runner import DENY_MARKERS, CommandResult, Runner, access_denied


class FakeStream:
    encoding = "utf-8"
    errors = "replace"

    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class AccessDeniedTests(unittest.TestCase):
    def test_every_marker_detected_case_insensitively_in_either_stream(self):
        self.assertTrue(len(DENY_MARKERS) >= 10)
        for marker in DENY_MARKERS:
            for result in (
                CommandResult(("x",), 1, marker.upper(), ""),
                CommandResult(("x",), 1, "", "prefix " + marker + " suffix"),
            ):
                self.assertTrue(access_denied(result), marker)

    def test_not_found_and_timeout_override_deny_text(self):
        self.assertFalse(access_denied(CommandResult(("x",), None, "", "permission denied", not_found=True)))
        self.assertFalse(access_denied(CommandResult(("x",), None, "must be root", "", timed_out=True)))
        self.assertFalse(access_denied(CommandResult(("x",), 1, "lock held", "try again")))
        self.assertEqual(CommandResult(("x",), 0, "out", "err").blob(), "out\nerr")


class RunnerValidationTests(unittest.TestCase):
    def test_bad_argv_rejected_before_spawning(self):
        with patch("shieldwall.runner.subprocess.Popen") as popen:
            for argv in ([], (), ["ok", 1], ["a\x00b"], [None]):
                with self.subTest(argv=argv):
                    with self.assertRaises(ValueError):
                        Runner().run(argv)
            popen.assert_not_called()

    def test_override_timeout_rejects_bad_types(self):
        runner = Runner(timeout=1)
        for bad in (True, "2", 0, float("nan")):
            with self.assertRaises(ValueError):
                runner.run(["x"], timeout=bad)


class RunnerSubprocessTests(unittest.TestCase):
    def test_exec_errors_mapped_to_command_results(self):
        cases = [
            (FileNotFoundError(), (None, "", "", True, False)),
            (PermissionError(), (None, "", "permission denied", False, True)),
            (OSError(), (126, "", "exec failed", False, False)),
            (OSError("exec format error"), (126, "", "exec format error", False, False)),
        ]
        for exc, expected in cases:
            with self.subTest(exc=exc):
                with patch("shieldwall.runner.subprocess.Popen", side_effect=exc):
                    result = Runner().run(["tool", "arg"])
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr, result.not_found, access_denied(result)),
                    expected,
                )
                self.assertFalse(result.timed_out)
                self.assertEqual(result.argv, ("tool", "arg"))

    def test_popen_invocation_and_environment(self):
        proc = Mock()
        proc.communicate.return_value = ("done", "")
        proc.returncode = 0
        with patch("shieldwall.runner.subprocess.Popen", return_value=proc) as popen, \
            patch.dict("os.environ", {"SHIELDWALL_SENTINEL": "present"}, clear=False):
            result = Runner(timeout=4).run(["nft", "list", "ruleset"])
        self.assertEqual(result, CommandResult(("nft", "list", "ruleset"), 0, "done", ""))
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ["nft", "list", "ruleset"])
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["text"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertTrue(kwargs["start_new_session"])
        self.assertEqual(kwargs["env"]["LC_ALL"], "C")
        self.assertEqual(kwargs["env"]["LANG"], "C")
        self.assertEqual(kwargs["env"]["SHIELDWALL_SENTINEL"], "present")
        proc.communicate.assert_called_once_with(timeout=4)

    def test_timeout_override_kills_and_returns_second_communicate_output(self):
        proc = Mock()
        proc.communicate.side_effect = [
            subprocess.TimeoutExpired(["cmd"], 0.25, output="first"),
            ("after", "err-after"),
        ]
        with patch("shieldwall.runner.subprocess.Popen", return_value=proc), \
            patch("shieldwall.runner._kill_group") as kill:
            result = Runner(timeout=5).run(["cmd"], timeout=0.25)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)
        self.assertEqual((result.stdout, result.stderr), ("after", "err-after"))
        self.assertEqual(proc.communicate.call_args_list[0].kwargs, {"timeout": 0.25})
        kill.assert_called_once_with(proc)

    def test_second_timeout_reads_buffered_streams_and_closes_them(self):
        proc = Mock()
        proc.stdout = FakeStream()
        proc.stderr = FakeStream()
        out_timeout = subprocess.TimeoutExpired(["cmd"], 0.2)
        proc.communicate.side_effect = [
            subprocess.TimeoutExpired(["cmd"], 0.2, output="fallback", stderr="fallback-err"),
            subprocess.TimeoutExpired(["cmd"], 0.2),
        ]
        proc._fileobj2output = {proc.stdout: [b"a\r\nb", b"\rc\n"]}
        proc.wait.side_effect = out_timeout
        with patch("shieldwall.runner.subprocess.Popen", return_value=proc), \
            patch("shieldwall.runner._kill_group"):
            result = Runner(timeout=0.2).run(["cmd"])
        self.assertTrue(result.timed_out)
        self.assertEqual(result.stdout, "a\nb\nc\n")
        self.assertEqual(result.stderr, "fallback-err")
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(proc.stderr.closed)

    def test_base_exception_kills_drains_and_reraises(self):
        for exc in (KeyboardInterrupt(), RuntimeError("boom")):
            proc = Mock()
            proc.communicate.side_effect = [exc, ("partial", "")]
            with self.subTest(exc=exc), \
                patch("shieldwall.runner.subprocess.Popen", return_value=proc), \
                patch("shieldwall.runner._kill_group") as kill:
                with self.assertRaises(type(exc)):
                    Runner().run(["cmd"])
            kill.assert_called_once_with(proc)
            self.assertEqual(proc.communicate.call_args_list[1].kwargs, {"timeout": 1.0})
