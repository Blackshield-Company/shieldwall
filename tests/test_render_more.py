import os
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from shieldwall.meter import armor_meter
from shieldwall.model import DISCLAIMER, Meter, Plate, Report
from shieldwall.palette import RGB
from shieldwall.render import COL_W, WIDTH, color_enabled, paint, render_text


def _lines(report, color=False):
    text = render_text(report, color=color)
    lines = text.split("\n")
    plain_lines = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
    assert all(len(line) == WIDTH for line in plain_lines), [len(line) for line in plain_lines]
    return text, lines


class ColorAndPaintTests(unittest.TestCase):
    def test_color_enabled_no_color_flag_and_env(self):
        tty_out = SimpleNamespace(isatty=lambda: True)
        plain_out = SimpleNamespace(isatty=lambda: False)
        with patch.dict(os.environ, {}, clear=True), patch("sys.stdout", tty_out):
            self.assertTrue(color_enabled(False))
            self.assertFalse(color_enabled(True))
        with patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True), patch("sys.stdout", tty_out):
            self.assertFalse(color_enabled(False))
        with patch.dict(os.environ, {"NO_COLOR": "0"}, clear=True), patch("sys.stdout", tty_out):
            self.assertFalse(color_enabled(False))
        with patch.dict(os.environ, {}, clear=True), patch("sys.stdout", plain_out):
            self.assertFalse(color_enabled(False))

    def test_paint_wraps_with_exact_rgb_or_returns_text(self):
        for name, (red, green, blue) in RGB.items():
            with self.subTest(name=name):
                self.assertEqual(paint("X", name, True), f"\033[38;2;{red};{green};{blue}mX\033[0m")
                self.assertEqual(paint("raw\x1b", name, False), "raw\x1b")


class RenderFooterAndHeaderTests(unittest.TestCase):
    def test_broken_evidence_capped_and_prioritized_over_unknown_errors(self):
        plates = [
            Plate("firewall", "intact", ["intact-evidence"], headline="ok", detail="ok"),
            Plate("ports", "broken", ["b1a", "b1b", "b1c"], headline="bad", detail="bad"),
            Plate("ssh", "broken", ["b2a", "b2b"], headline="bad", detail="bad"),
            Plate("updates", "unknown", [], headline="unknown", detail="unknown", error="p3-error"),
            Plate("secrets", "unknown", [], headline="unknown", detail="unknown", error="p4-error"),
        ]
        report = Report("local", plates, armor_meter([p.status for p in plates]))
        text, lines = _lines(report)
        self.assertEqual(len(lines), 16)
        footer = [line[1:-1].strip() for line in lines[-5:-1]]
        self.assertEqual(footer, ["b1a", "b1b", "b2a", "no changes will be applied from this screen"])
        for absent in ("b1c", "b2b", "intact-evidence", "p3-error", "p4-error"):
            self.assertNotIn(absent, text)

    def test_broken_without_evidence_falls_back_to_unknown_errors(self):
        plates = [
            Plate("ports", "broken", [], headline="bad", detail="bad"),
            Plate("ssh", "unknown", [], headline="unknown", detail="unknown", error="ssh denied"),
            Plate("secrets", "unknown", [], headline="unknown", detail="unknown", error="sec denied"),
            Plate("updates", "scored", [], headline="1", detail="apt", error="ignored error"),
        ]
        report = Report("local", plates, armor_meter([p.status for p in plates]))
        _, lines = _lines(report)
        footer = [line[1:-1].strip() for line in lines[-4:-1]]
        self.assertEqual(
            footer,
            ["ssh: ssh denied", "secrets: sec denied", "no changes will be applied from this screen"],
        )
        self.assertNotIn("ignored error", "\n".join(lines))

    def test_unknown_error_footer_limited_to_two_and_long_lines_shortened(self):
        long_ev = "x" * 120
        plates = [
            Plate("ssh", "broken", [long_ev], headline="h", detail="d"),
        ]
        report = Report("local", plates, Meter(0, "blood"))
        _, lines = _lines(report)
        self.assertEqual(lines[-3], "| " + long_ev[:74] + "." + "|")

        unknowns = [
            Plate(f"p{i}", "unknown", [], headline="unknown", detail="u", error=f"err{i}")
            for i in range(3)
        ]
        report = Report("local", unknowns, Meter(0, "bone"))
        _, lines = _lines(report)
        self.assertEqual(
            [line[1:-1].strip() for line in lines[-4:-1]],
            ["p0: err0", "p1: err1", "no changes will be applied from this screen"],
        )

    def test_only_read_only_footer_when_no_broken_or_unknown_error(self):
        plates = [Plate("firewall", "scored", ["ev"], headline="h", detail="d", error="not-shown")]
        report = Report("local", plates, armor_meter(["scored"]))
        _, lines = _lines(report)
        self.assertEqual(len(lines), 13)
        self.assertEqual(lines[-2][1:-1].strip(), "no changes will be applied from this screen")

    def test_host_cell_and_bar_formatting(self):
        long_host = "h" * 40
        intact = [Plate("firewall", "intact", [], headline="H" * 20, detail="d")]
        report = Report(long_host, intact, Meter(100, "steel"))
        _, lines = _lines(report, color=False)
        header = lines[1]
        self.assertIn("host: " + "h" * 24 + " ", header)
        self.assertNotIn("h" * 25, header)
        self.assertIn("H" * 14, lines[7])
        self.assertNotIn("H" * 15, lines[7])
        self.assertIn("[####################]  ARMOR 100  steel / plates intact", lines[3])
        self.assertIn(DISCLAIMER, lines[4])

        low = Report("local", [], Meter(-20, "odd-label"))
        text, lines = _lines(low, color=True)
        self.assertIn("[::::::::::::::::::::]  ARMOR -20 ", "\n".join(lines))
        self.assertIn("\033[38;2;232;220;196m  [", text)
        self.assertEqual(COL_W, 15)
