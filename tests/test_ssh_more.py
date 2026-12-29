import tempfile
import unittest
from pathlib import Path

from shieldwall.collectors.ssh import (
    SSHEvent,
    collect_ssh,
    merge_logs,
    parse_ssh_log,
    read_auth_file,
    ssh_plate,
)
from shieldwall.commands import AUTH_LOG_PATHS, journal_argv
from tests.fakes import FakeRunner, canned, missing_log


class SSHParseMoreTests(unittest.TestCase):
    def _count_failed(self, text):
        return sum(1 for e in parse_ssh_log(text) if e.kind == "failed")

    def test_repeat_leading_zeros_and_timestamps(self):
        text = (
            "Oct 16 03:12:01 h sshd[5]: message repeated 0003 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]\n"
            "2026-01-02T03:04:05+00:00 host sshd[6]: Accepted publickey for u from 198.51.100.7 port 2222 ssh2\n"
        )
        events = parse_ssh_log(text)
        failed = [e for e in events if e.kind == "failed"]
        accepted = [e for e in events if e.kind == "accepted"]
        self.assertEqual(len(failed), 3)
        self.assertTrue(all(e.when == "Oct 16 03:12:01" for e in failed))
        self.assertEqual((accepted[0].when, accepted[0].address), ("2026-01-02T03:04:05+00:00", "198.51.100.7"))

    def test_hint_line_counts_use_strongest_non_failed_kind(self):
        base = "Oct 16 03:12:01 h sshd[9]: "
        two_pam = "\n".join(
            [
                base + "pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9",
                base + "pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9",
            ]
        )
        self.assertEqual(self._count_failed(two_pam), 2)

        three_invalid_one_pam = "\n".join(
            [base + f"Invalid user u{i} from 203.0.113.9 port {i}" for i in range(3)]
            + [base + "pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9"]
        )
        self.assertEqual(self._count_failed(three_invalid_one_pam), 3)

        with_failed = three_invalid_one_pam + "\n" + base + "Failed password for u0 from 203.0.113.9 port 0 ssh2"
        self.assertEqual(self._count_failed(with_failed), 1)

    def test_pid_scoping_and_trailing_colon_address(self):
        text = (
            "Oct 16 03:12:01 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
            "Oct 16 03:12:02 h sshd[2]: Invalid user root from 203.0.113.9 port 1\n"
            "Oct 16 03:12:03 h sshd[3]: Invalid user bob from 198.51.100.4:\n"
        )
        events = parse_ssh_log(text)
        self.assertEqual(len(events), 3)
        self.assertEqual(events[-1].address, "198.51.100.4")
        self.assertTrue(all(e.kind == "failed" for e in events))

    def test_merge_logs_keeps_within_source_repeats_and_dedupes_across_sources(self):
        self.assertEqual(merge_logs(["a\na"]), "a\na")
        self.assertEqual(merge_logs(["", "x\nx"]), "x\nx")
        self.assertEqual(merge_logs(["a\nb", "b\nc"]), "a\nb\nc")
        self.assertEqual(merge_logs(["a\nb", "a\nc\nb"]), "a\nb\nc")

    def test_read_auth_file_tail_boundary_and_utf8_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            first = b"x" * 40 + b"\n"
            second = b"second-line\n"
            third = b"third-line\n"
            path.write_bytes(first + second + third)
            max_bytes = len(second) + len(third) + 5
            self.assertEqual(read_auth_file(str(path), max_bytes=max_bytes), (second + third).decode())
            self.assertEqual(
                read_auth_file(str(path), max_bytes=len(first) + len(second) + len(third)),
                (first + second + third).decode(),
            )
            raw = Path(tmp) / "raw.log"
            raw.write_bytes(b"ok\n\xff\n")
            self.assertEqual(read_auth_file(str(raw)), "ok\n\ufffd\n")

    def test_ssh_plate_window_details_and_boundaries(self):
        events = [
            SSHEvent("accepted", "198.51.100.1", "Oct 16 00:00:00"),
            SSHEvent("failed", "203.0.113.12345", ""),
        ]
        plate = ssh_plate(events, last_n=1, fail_broken=2, source="journal")
        self.assertEqual((plate.status, plate.detail, plate.headline), ("scored", "see log", "1 failed"))
        self.assertEqual(plate.evidence[:3], ["accepted: 1", "failed: 1", "source: journal"])
        self.assertEqual(plate.evidence[3:], ["failed 203.0.113.12345"])

        exact14 = [SSHEvent("accepted", "12345678901234", "T")]
        p14 = ssh_plate(exact14, last_n=20, fail_broken=1, source="s")
        self.assertEqual(p14.detail, "12345678901234")
        self.assertEqual(p14.evidence[-1], "T accepted 12345678901234")

        all_window = ssh_plate(events, last_n=0, fail_broken=3, source="s")
        self.assertEqual(len(all_window.evidence), 5)


class SSHCollectMoreTests(unittest.TestCase):
    def test_journal_stderr_hint_with_real_logins_still_counts(self):
        log = "\n".join(
            f"Oct 16 03:12:{10 + i} h sshd[{i}]: Failed password for root from 203.0.113.9 port {i} ssh2"
            for i in range(10)
        )
        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(
                argv,
                log,
                stderr="Hint: You are currently not seeing messages from other users.",
                returncode=0,
            )
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual(plate.status, "broken")
        self.assertIn("failed: 10", plate.evidence)

    def test_partial_journal_timeout_with_other_unit_empty_falls_back_unknown(self):
        mapping = {
            tuple(journal_argv("ssh")): canned(journal_argv("ssh"), timed_out=True),
            tuple(journal_argv("sshd")): canned(journal_argv("sshd"), "-- No entries --\n"),
        }
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual(plate.status, "unknown")
        self.assertEqual(plate.error, "journalctl ssh timed out")
        self.assertEqual(plate.detail, "logs unreadable")

    def test_journal_missing_stops_second_unit_and_auth_secure_fallback(self):
        auth = "Oct 12 10:16:02 host sshd[124]: Failed password for user from 198.51.100.20 port 22 ssh2\n"
        seen_paths = []

        def reader(path):
            seen_paths.append(path)
            if path == "/var/log/secure":
                return auth
            raise FileNotFoundError(path)

        runner = FakeRunner({})
        plate = collect_ssh(runner, log_reader=reader)
        self.assertEqual(plate.status, "scored")
        self.assertIn("source: /var/log/secure", plate.evidence)
        self.assertEqual(runner.calls, [tuple(journal_argv("ssh"))])
        self.assertEqual(seen_paths, list(AUTH_LOG_PATHS))

    def test_auth_file_errors_and_journal_no_files_error_precedence(self):
        paths = []

        def reader(path):
            paths.append(path)
            if path.endswith("auth.log"):
                raise PermissionError("denied")
            raise FileNotFoundError(path)

        plate = collect_ssh(FakeRunner({}), log_reader=reader)
        self.assertEqual(plate.status, "unknown")
        self.assertEqual(plate.error, "permission denied: /var/log/auth.log")
        self.assertEqual(plate.detail, "logs unreadable")

        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(argv, "", stderr="No journal files were found.", returncode=1)
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual((plate.status, plate.error), ("unknown", "no journal files"))
