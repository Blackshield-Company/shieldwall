import unittest

from shieldwall.collectors.updates import (
    collect_updates,
    parse_apt_upgradable,
    parse_checkupdates,
    parse_dnf_check_update,
    updates_plate,
)
from shieldwall.commands import APT_ARGV, CHECKUPDATES_ARGV, DNF_ARGV
from tests.fakes import FakeRunner, canned


class UpdateParserMoreTests(unittest.TestCase):
    def test_apt_filters_metadata_and_note_lines(self):
        text = "\n".join(
            [
                "Listing... Done",
                "WARNING: apt does not have a stable CLI interface.",
                "N: Note about package/foo",
                "W: Warning /thing",
                "E: Error /thing",
                "  curl/stable-security 1:2 amd64 [upgradable from: 1]",
                "libc6/jammy-updates 2 amd64",
                "1 upgraded, 0 newly installed.",
                "plainword 1.0",
            ]
        )
        self.assertEqual(parse_apt_upgradable(text), ["curl", "libc6"])

    def test_dnf_return_codes_arches_and_obsolete_only_output(self):
        self.assertEqual(parse_dnf_check_update("bash.x86_64 1 updates\n", 0), [])
        self.assertIsNone(parse_dnf_check_update("bash.x86_64 1 updates\n", None))
        self.assertIsNone(parse_dnf_check_update("Obsoleting Packages\nold.x86_64 1 @fedora\n", 100))
        text = (
            "a.aarch64 1 updates\n"
            "b.i686 1 updates\n"
            "c.ppc64le 1 updates\n"
            "d.s390x 1 updates\n"
            "e.armv7hl 1 updates\n"
        )
        self.assertEqual(
            parse_dnf_check_update(text, 100),
            ["a.aarch64", "b.i686", "c.ppc64le", "d.s390x", "e.armv7hl"],
        )

    def test_checkupdates_nonzero_exit_rejects_even_package_lines(self):
        self.assertIsNone(parse_checkupdates("bash 1 -> 2\n", 1))
        self.assertIsNone(parse_checkupdates("bash 1 -> 2\n", None))
        plate = collect_updates(
            FakeRunner({tuple(CHECKUPDATES_ARGV): canned(CHECKUPDATES_ARGV, "bash 1 -> 2\n", returncode=1)})
        )
        self.assertEqual(plate.status, "unknown")
        self.assertEqual(plate.error, "checkupdates exited 1")

    def test_updates_plate_evidence_limit_and_zero(self):
        plate = updates_plate("dnf", [f"p{i}" for i in range(10)])
        self.assertEqual(plate.status, "scored")
        self.assertEqual(plate.headline, "10 pending")
        self.assertEqual(plate.detail, "dnf")
        self.assertEqual(plate.evidence[0], "10 pending via dnf")
        self.assertEqual(plate.evidence[1:9], [f"p{i}" for i in range(8)])
        self.assertEqual(plate.evidence[9], "2 more")

        clean = updates_plate("apt", [])
        self.assertEqual((clean.status, clean.headline, clean.evidence), ("intact", "0 pending", ["0 pending via apt"]))


class UpdateCollectPrecedenceTests(unittest.TestCase):
    def test_apt_failure_stops_without_trying_other_backends(self):
        runner = FakeRunner(
            {
                tuple(APT_ARGV): canned(APT_ARGV, timed_out=True),
                tuple(DNF_ARGV): canned(DNF_ARGV, "Last metadata expiration check: now\n", returncode=0),
            }
        )
        plate = collect_updates(runner)
        self.assertEqual((plate.status, plate.error, plate.detail), ("unknown", "apt timed out", "apt"))
        self.assertEqual(runner.calls, [tuple(APT_ARGV)])

    def test_apt_permission_denied_detected_before_exit_code(self):
        runner = FakeRunner(
            {tuple(APT_ARGV): canned(APT_ARGV, stderr="E: Permission denied", returncode=100)}
        )
        plate = collect_updates(runner)
        self.assertEqual((plate.status, plate.error), ("unknown", "apt: permission denied"))

    def test_dnf_errors_stop_without_checkupdates_and_clean_dnf_passes(self):
        base = {tuple(APT_ARGV): canned(APT_ARGV, not_found=True)}
        for result, error in (
            (canned(DNF_ARGV, timed_out=True), "dnf timed out"),
            (canned(DNF_ARGV, stderr="must be root", returncode=1), "dnf: permission denied"),
            (canned(DNF_ARGV, "unparseable", returncode=100), "dnf exited 100"),
        ):
            runner = FakeRunner({**base, tuple(DNF_ARGV): result})
            plate = collect_updates(runner)
            self.assertEqual((plate.status, plate.error), ("unknown", error))
            self.assertNotIn(tuple(CHECKUPDATES_ARGV), runner.calls)

        clean = collect_updates(
            FakeRunner({**base, tuple(DNF_ARGV): canned(DNF_ARGV, "Last metadata expiration check: now\n", returncode=0)})
        )
        self.assertEqual((clean.status, clean.detail), ("intact", "dnf"))

    def test_checkupdates_timeout_and_permission_unknown(self):
        base = {
            tuple(APT_ARGV): canned(APT_ARGV, not_found=True),
            tuple(DNF_ARGV): canned(DNF_ARGV, not_found=True),
        }
        for result, error in (
            (canned(CHECKUPDATES_ARGV, timed_out=True), "checkupdates timed out"),
            (canned(CHECKUPDATES_ARGV, stderr="access denied", returncode=1), "checkupdates: permission denied"),
        ):
            plate = collect_updates(FakeRunner({**base, tuple(CHECKUPDATES_ARGV): result}))
            self.assertEqual((plate.status, plate.error, plate.detail), ("unknown", error, "pacman"))
