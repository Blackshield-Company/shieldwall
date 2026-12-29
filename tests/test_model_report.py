import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shieldwall.commands import (
    APT_ARGV,
    CHECKUPDATES_ARGV,
    DNF_ARGV,
    FIREWALLD_LIST_ARGV,
    FIREWALLD_STATE_ARGV,
    NFT_ARGV,
    SS_ARGV,
    UFW_STATUS_ARGV,
    UFW_VERBOSE_ARGV,
    journal_argv,
    secretsweep_argv,
)
from shieldwall.meter import armor_meter, meter_phrase
from shieldwall.model import DISCLAIMER, PLATE_NAMES, Meter, Plate, Report, unknown_plate
from shieldwall.report import collect_report
from tests.fakes import FakeRunner, missing_log


class ModelAndMeterTests(unittest.TestCase):
    def test_plate_rejects_invalid_statuses(self):
        for status in ("", "healthy", "INTACT", None, 1):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    Plate("ssh", status)

    def test_plate_and_report_dicts_are_detached_snapshots(self):
        plate = Plate("ssh", "scored", evidence=[1, None, "ok"], headline="h", detail="d", error=None)
        self.assertEqual(plate.evidence, ["1", "None", "ok"])
        meter = Meter(score=40, label="bone")
        report = Report("box", [plate], meter, read_only=False)
        data = report.to_dict()
        self.assertEqual(
            set(data), {"host", "read_only", "disclaimer", "meter", "plates"}
        )
        self.assertFalse(data["read_only"])
        self.assertEqual(data["disclaimer"], DISCLAIMER)
        self.assertEqual(meter.disclaimer, DISCLAIMER)
        self.assertEqual(
            set(data["plates"][0]),
            {"name", "status", "headline", "detail", "evidence", "error"},
        )
        data["plates"][0]["evidence"].append("changed")
        data["meter"]["score"] = 99
        self.assertEqual(plate.evidence, ["1", "None", "ok"])
        self.assertEqual(meter.score, 40)

    def test_unknown_plate_fields(self):
        plate = unknown_plate("ports", "denied")
        self.assertEqual(
            (plate.name, plate.status, plate.headline, plate.detail, plate.evidence, plate.error),
            ("ports", "unknown", "unknown", "unreadable", ["denied"], "denied"),
        )
        custom = unknown_plate("secrets", "bad path", "bad config")
        self.assertEqual(custom.detail, "bad config")

    def test_meter_score_cap_and_exact_phrases(self):
        self.assertEqual(armor_meter(["intact"] * 6).score, 100)
        self.assertEqual(armor_meter(["intact"] * 6).label, "steel")
        self.assertEqual(meter_phrase(armor_meter(["intact"] * 5), ["intact"] * 5), "steel / plates intact")
        self.assertEqual(
            meter_phrase(Meter(0, "blood"), ["broken", "intact"]),
            "blood / 1 plate broken",
        )
        self.assertEqual(
            meter_phrase(Meter(70, "bone"), ["intact", "unknown"]),
            "bone / coverage worn",
        )
        with self.assertRaises(ValueError):
            armor_meter(["intact", "fine"])


class CommandTests(unittest.TestCase):
    def test_fixed_argv_constants(self):
        self.assertEqual(NFT_ARGV, ["nft", "list", "ruleset"])
        self.assertEqual(FIREWALLD_STATE_ARGV, ["firewall-cmd", "--state"])
        self.assertEqual(FIREWALLD_LIST_ARGV, ["firewall-cmd", "--list-all"])
        self.assertEqual(UFW_STATUS_ARGV, ["ufw", "status"])
        self.assertEqual(UFW_VERBOSE_ARGV, ["ufw", "status", "verbose"])
        self.assertEqual(SS_ARGV, ["ss", "-H", "-tulpn"])
        self.assertEqual(APT_ARGV, ["apt", "list", "--upgradable"])
        self.assertEqual(DNF_ARGV, ["dnf", "check-update"])
        self.assertEqual(CHECKUPDATES_ARGV, ["checkupdates"])

    def test_journal_argv_is_fresh_and_restricted(self):
        expected = ["journalctl", "-u", "ssh", "-o", "short-iso", "-n", "400", "--no-pager"]
        argv = journal_argv("ssh")
        self.assertEqual(argv, expected)
        argv.append("--bad")
        self.assertEqual(journal_argv("ssh"), expected)
        self.assertEqual(journal_argv("sshd")[2], "sshd")
        for bad in ("", "SSH", "sshd;id", None, 1):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    journal_argv(bad)

    def test_secretsweep_argv_rejects_bad_paths_and_keeps_plain_relative_paths(self):
        for bad in ("", "a\x00b", "-\x00", None, 123, b"path"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    secretsweep_argv(bad)
        self.assertEqual(
            secretsweep_argv("relative dir/file"),
            ["secretsweep", "scan", "relative dir/file", "--format", "json"],
        )


class ReportAssemblyTests(unittest.TestCase):
    def test_all_plates_present_with_isolated_config_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ({"ports": {"allow": ["22/sctp"]}, "secrets": {"path": tmp}}, "ports", "bad allowlist", "allowlist not readable:"),
                ({"ssh": {"fail_broken": "many"}, "secrets": {"path": tmp}}, "ssh", "bad config", "ssh settings not readable:"),
                ({"secrets": {"path": 123}}, "secrets", "bad config", "secrets settings not readable:"),
            ]
            for cfg, name, detail, error_start in cases:
                with self.subTest(name=name):
                    runner = FakeRunner({})
                    report = collect_report(
                        cfg,
                        runner,
                        proc_reader=lambda: {},
                        log_reader=missing_log,
                        which=lambda _name: self.fail("which should not be called for bad secrets config")
                        if name == "secrets"
                        else None,
                    )
                    self.assertEqual([p.name for p in report.plates], list(PLATE_NAMES))
                    plate = next(p for p in report.plates if p.name == name)
                    self.assertEqual((plate.status, plate.detail), ("unknown", detail))
                    self.assertTrue(plate.error.startswith(error_start), plate.error)
                    self.assertEqual(plate.evidence, [plate.error])
                    expected_meter = armor_meter([p.status for p in report.plates])
                    self.assertEqual(report.meter.to_dict(), expected_meter.to_dict())
                    self.assertTrue(report.read_only)
                    if name == "ports":
                        self.assertNotIn(tuple(SS_ARGV), runner.calls)
                    if name == "ssh":
                        self.assertFalse(any(call[0] == "journalctl" for call in runner.calls))
                    self.assertIn(tuple(NFT_ARGV), runner.calls)

    def test_non_dict_config_defaults_each_section(self):
        with patch(
            "shieldwall.report.collect_secrets",
            return_value=Plate("secrets", "intact", headline="0 hits"),
        ) as collect_secrets:
            report = collect_report(
                "not a dict",
                FakeRunner({}),
                proc_reader=lambda: {},
                log_reader=missing_log,
                which=None,
            )
        self.assertEqual(report.plates[-1].name, "secrets")
        self.assertEqual(collect_secrets.call_args.args[1], ".")
        self.assertIsNone(collect_secrets.call_args.kwargs["which"])

    def test_settings_forwarded_to_collectors(self):
        sentinel_ports = Plate("ports", "intact")
        sentinel_ssh = Plate("ssh", "intact")
        sentinel_secrets = Plate("secrets", "intact")
        reader = lambda _path: ""
        with tempfile.TemporaryDirectory() as tmp, \
            patch("shieldwall.report.collect_ports", return_value=sentinel_ports) as cp, \
            patch("shieldwall.report.collect_ssh", return_value=sentinel_ssh) as cs, \
            patch("shieldwall.report.collect_secrets", return_value=sentinel_secrets) as csec:
            cfg = {
                "ports": {"allow": ["22/tcp"]},
                "ssh": {"last_n": "4", "fail_broken": "2"},
                "secrets": {"path": tmp},
            }
            report = collect_report(cfg, FakeRunner({}), log_reader=reader, which=None)
            self.assertEqual(report.plates[1], sentinel_ports)
            self.assertEqual(report.plates[2], sentinel_ssh)
            self.assertEqual(report.plates[4], sentinel_secrets)
            allow = cp.call_args.args[1]
            self.assertTrue(allow.allows("tcp", 22))
            self.assertFalse(allow.allows("udp", 22))
            self.assertEqual(cs.call_args.kwargs, {"last_n": 4, "fail_broken": 2, "log_reader": reader})
            self.assertEqual(csec.call_args.args[1], tmp)
            self.assertIsNone(csec.call_args.kwargs["which"])

    def test_host_precedence_and_local_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {"secrets": {"path": tmp}}
            common = dict(proc_reader=lambda: {}, log_reader=missing_log, which=lambda _n: None)
            with patch("shieldwall.report.socket.gethostname", side_effect=AssertionError("hostname called")):
                self.assertEqual(collect_report(cfg, FakeRunner({}), host="explicit", **common).host, "explicit")
            with patch("shieldwall.report.socket.gethostname", return_value="sys-host"):
                self.assertEqual(collect_report(cfg, FakeRunner({}), host="", **common).host, "sys-host")
            with patch("shieldwall.report.socket.gethostname", return_value=""):
                self.assertEqual(collect_report(cfg, FakeRunner({}), host=None, **common).host, "local")
