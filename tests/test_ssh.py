import unittest

from shieldwall.collectors.ssh import collect_ssh, parse_ssh_log, ssh_plate
from shieldwall.commands import journal_argv
from tests.fakes import FakeRunner, canned, missing_log

JOURNAL = """
2026-10-12T10:15:01+0000 host sshd[123]: Accepted publickey for notausername from 192.0.2.10 port 54321 ssh2
2026-10-12T10:16:02+0000 host sshd[124]: Failed password for invalid user admin from 198.51.100.20 port 22 ssh2
2026-10-12T10:17:03+0000 host sshd[125]: Invalid user guest from 203.0.113.5
2026-10-12T10:18:04+0000 host sshd[126]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.8
"""

AUTH = """
Oct 12 10:15:01 host sshd[123]: Accepted password for notausername from 192.0.2.10 port 22 ssh2
Oct 12 10:16:02 host sshd[124]: Failed password for user from 198.51.100.20 port 22 ssh2
"""


class SSHParseTests(unittest.TestCase):
    def test_journal_accepted_and_failed(self):
        events = parse_ssh_log(JOURNAL)
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0].kind, "accepted")
        self.assertEqual(events[0].address, "192.0.2.10")
        self.assertEqual(events[1].kind, "failed")
        self.assertEqual(events[1].address, "198.51.100.20")
        self.assertEqual(events[2].address, "203.0.113.5")
        self.assertEqual(events[3].address, "192.0.2.8")
        blob = " ".join(f"{event.kind} {event.address}" for event in events)
        self.assertNotIn("notausername", blob)
        self.assertNotIn("admin", blob)

    def test_auth_log_variant(self):
        events = parse_ssh_log(AUTH)
        self.assertEqual(events[0].when, "Oct 12 10:15:01")
        self.assertEqual(events[1].kind, "failed")
        self.assertEqual(events[1].address, "198.51.100.20")

    def test_last_n_and_thresholds(self):
        events = parse_ssh_log("\n".join(
            f"2026-10-12T10:00:{index:02d}+0000 host sshd[1]: Failed password for user from 192.0.2.10 port 22 ssh2"
            for index in range(12)
        ))
        window = ssh_plate(events, last_n=5, fail_broken=20, source="journal")
        self.assertEqual(window.status, "scored")
        self.assertEqual(window.headline, "12 failed")
        self.assertEqual(sum(line.endswith("failed 192.0.2.10") for line in window.evidence), 5)
        broken = ssh_plate(events, last_n=5, fail_broken=10, source="journal")
        self.assertEqual(broken.status, "broken")
        quiet = ssh_plate(parse_ssh_log(AUTH[:0]), last_n=20, fail_broken=10, source="journal")
        self.assertEqual(quiet.status, "intact")


    def _failed(self, text):
        return sum(event.kind == "failed" for event in parse_ssh_log(text))

    def test_good_logins_do_not_push_out_the_failures(self):
        failed = "\n".join(
            f"Oct 16 03:10:{index:02d} h sshd[{index}]: Failed password for root from 203.0.113.9 port 1 ssh2"
            for index in range(30)
        )
        good = "\n".join(
            f"Oct 16 08:10:{index:02d} h sshd[9{index}]: Accepted publickey for me from 198.51.100.4 port 1 ssh2"
            for index in range(20)
        )
        plate = ssh_plate(parse_ssh_log(f"{failed}\n{good}"), 20, 10, "journal")
        self.assertEqual((plate.status, plate.headline), ("broken", "30 failed"))

    def test_one_try_counts_once(self):
        lines = [
            "Oct 16 03:12:01 h sshd[7]: Invalid user bob from 203.0.113.9 port 5",
            "Oct 16 03:12:02 h sshd[7]: pam_unix(sshd:auth): authentication failure; logname= rhost=203.0.113.9",
            "Oct 16 03:12:04 h sshd[7]: Failed password for invalid user bob from 203.0.113.9 port 5 ssh2",
        ]
        self.assertEqual(self._failed("\n".join(lines)), 1)
        self.assertEqual(self._failed("\n".join(lines[:2])), 1)

    def test_repeated_and_same_second_lines_all_count(self):
        line = "Failed password for root from 203.0.113.9 port 1 ssh2"
        self.assertEqual(self._failed(f"{line}\n{line}"), 2)
        self.assertEqual(self._failed(f"Oct 16 h sshd[1]: message repeated 15 times: [ {line}]"), 15)

    def test_long_username_cannot_hide_failures(self):
        text = "\n".join(
            f"Dec 01 03:12:10 h sshd[{i + 1}]: Failed password for invalid user {'a' * 5000} "
            f"from 203.0.113.9 port {1000 + i} ssh2"
            for i in range(12)
        )
        events = parse_ssh_log(text)
        self.assertEqual(sum(event.kind == "failed" for event in events), 12)
        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(argv, text)
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual(plate.status, "broken")

    def test_repeat_marker_in_username_is_not_a_syslog_repeat(self):
        failed = (
            "Dec 01 03:12:01 h sshd[1]: Failed password for invalid user "
            "message repeated 999 times: [ x from 203.0.113.9 port 1 ssh2"
        )
        self.assertEqual(self._failed(failed), 1)
        invalid = (
            "Dec 01 03:12:01 h sshd[2]: Invalid user "
            "message repeated 500 times: [ from 203.0.113.9 port 1"
        )
        self.assertEqual(self._failed(invalid), 1)

    def test_long_unmatched_lines_parse_quickly(self):
        import time

        blob = "\n".join(
            [
                "Failed password for " * 30000,
                "from x port 1 " + "Failed password for " * 30000,
                "Invalid user " * 30000 + "done",
            ]
        )
        started = time.monotonic()
        parse_ssh_log(blob)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_huge_repeat_count_is_bounded_and_does_not_crash(self):
        line = (
            "Dec 01 03:12:01 h sshd[1]: message repeated " + "9" * 5000
            + " times: [ Failed password for root from 203.0.113.9 port 1 ssh2 ]"
        )
        events = parse_ssh_log(line)
        self.assertEqual(sum(event.kind == "failed" for event in events), 1000)

    def test_odd_login_names(self):
        for name in ("", "two words", "x from 192.0.2.1 port 2"):
            line = f"h sshd-session[1]: Failed password for invalid user {name} from 203.0.113.9 port 1 ssh2"
            self.assertEqual([event.address for event in parse_ssh_log(line)], ["203.0.113.9"])


class SSHCollectTests(unittest.TestCase):
    def _journal_map(self, text, stderr="", returncode=0):
        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(argv, text if unit == "sshd" else "", stderr, returncode)
        return mapping

    def test_journal_scored_and_hides_username(self):
        runner = FakeRunner(self._journal_map(JOURNAL))
        plate = collect_ssh(runner, log_reader=missing_log)
        self.assertEqual(plate.status, "scored")
        blob = "\n".join(plate.evidence)
        self.assertIn("192.0.2.10", blob)
        self.assertIn("198.51.100.20", blob)
        self.assertNotIn("notausername", blob)
        self.assertNotIn("Accepted publickey for", blob)

    def test_auth_log_fallback(self):
        runner = FakeRunner({})

        def reader(path):
            if path == "/var/log/auth.log":
                return AUTH
            raise FileNotFoundError(path)

        plate = collect_ssh(runner, log_reader=reader)
        self.assertEqual(plate.status, "scored")
        self.assertIn("source: /var/log/auth.log", plate.evidence)
        self.assertNotIn("notausername", "\n".join(plate.evidence))

    def test_permission_is_unknown_not_intact(self):
        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(
                argv,
                stderr="Hint: You are currently not seeing messages from other users and the system.",
                returncode=0,
            )
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual(plate.status, "unknown")
        self.assertNotEqual(plate.status, "intact")

    def test_unreadable_journal_is_unknown_not_intact(self):
        plate = collect_ssh(FakeRunner(self._journal_map("something else")), log_reader=missing_log)
        self.assertEqual(plate.status, "unknown")
        started = "Oct 16 03:12:01 h systemd[1]: Started ssh.service - OpenBSD Secure Shell server."
        plate = collect_ssh(FakeRunner(self._journal_map(started)), log_reader=missing_log)
        self.assertEqual(plate.status, "intact")

    def test_no_entries_with_a_hint_is_unknown(self):
        runner = FakeRunner(
            self._journal_map("-- No entries --\n", "Hint: You are currently not seeing messages from other users.")
        )
        self.assertEqual(collect_ssh(runner, log_reader=missing_log).status, "unknown")

    def test_login_name_cannot_blind_the_check(self):
        text = "\n".join(
            f"Oct 16 03:12:{index} h sshd[{index}]: Failed password for invalid user access denied "
            "from 203.0.113.9 port 1 ssh2"
            for index in range(10, 22)
        )
        plate = collect_ssh(FakeRunner(self._journal_map(text)), log_reader=missing_log)
        self.assertEqual(plate.status, "broken")

    def test_two_unit_names_for_one_log_count_once(self):
        mapping = {}
        for unit in ("ssh", "sshd"):
            argv = journal_argv(unit)
            mapping[tuple(argv)] = canned(argv, JOURNAL)
        plate = collect_ssh(FakeRunner(mapping), log_reader=missing_log)
        self.assertEqual(plate.headline, "3 failed")

    def test_other_services_in_the_auth_log_are_not_ssh(self):
        mail = "\n".join(
            f"Oct 16 03:12:{index} h auth: pam_unix(dovecot:auth): authentication failure; rhost=203.0.113.9"
            for index in range(10, 22)
        )
        plate = collect_ssh(FakeRunner({}), log_reader=lambda _path: mail)
        self.assertEqual(plate.status, "unknown")
        self.assertIn("no ssh lines", plate.error)
        with_ssh = f"{mail}\nOct 16 03:13:01 h sshd[8]: Server listening on 0.0.0.0 port 22."
        plate = collect_ssh(FakeRunner({}), log_reader=lambda _path: with_ssh)
        self.assertEqual(plate.status, "intact")

    def test_no_source_is_unknown(self):
        plate = collect_ssh(FakeRunner({}), log_reader=missing_log)
        self.assertEqual(plate.status, "unknown")
        self.assertIn("no ssh log", plate.error)

    def test_journal_unit_is_fixed(self):
        self.assertEqual(journal_argv("ssh")[0:4], ["journalctl", "-u", "ssh", "-o"])
        self.assertIn("short-iso", journal_argv("sshd"))
        with self.assertRaises(ValueError):
            journal_argv("ssh;id")
