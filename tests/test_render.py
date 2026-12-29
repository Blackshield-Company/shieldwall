import re
import unittest

from shieldwall.meter import armor_meter
from shieldwall.model import DISCLAIMER, Meter, Plate, Report
from shieldwall.render import WIDTH, render_text


def _report():
    plates = [
        Plate("firewall", "intact", ["nft input policy drop"], headline="nft enabled", detail="drop in"),
        Plate("ports", "broken", ["tcp :443 0.0.0.0 caddy not in allowlist"], headline="2 listen", detail=":443 ?"),
        Plate("ssh", "scored", ["failed: 1", "accepted 192.0.2.10"], headline="1 failed", detail="192.0.2.10"),
        Plate("updates", "scored", ["12 pending via apt"], headline="12 pending", detail="apt"),
        Plate("secrets", "intact", ["no hits in ."], headline="0 hits", detail="."),
    ]
    return Report("local", plates, armor_meter([plate.status for plate in plates]))


class RenderTests(unittest.TestCase):
    def test_one_screen_contains_plates_and_disclaimer(self):
        text = render_text(_report(), color=False)
        self.assertIn("SHIELDWALL", text)
        self.assertIn("ARMOR", text)
        self.assertIn(DISCLAIMER, text)
        self.assertIn("no changes will be applied from this screen", text)
        for name in ("FIREWALL", "PORTS", "SSH", "UPDATES", "SECRETS"):
            self.assertIn(name, text)
        self.assertIn("[broken]", text)
        self.assertIn("blood", text)
        self.assertNotIn("\033", text)

    def test_color_uses_blackshield_blood(self):
        text = render_text(_report(), color=True)
        self.assertIn("\033[38;2;139;0;0m", text)
        self.assertIn("\033[38;2;140;156;168m", text)
        self.assertIn("\033[38;2;232;220;196m", text)
        self.assertIn(DISCLAIMER, text)

    def test_untrusted_text_cannot_inject_controls_or_break_frame(self):
        plates = [
            Plate("ports\x1b[2J", "broken", ["first\nsecond\x07\x08\x9b31m"], headline="h\x1b]0;x\x07", detail="d\re"),
            Plate("ssh", "unknown", [], headline="ok", detail="ok", error="err\x1b[31m"),
        ]
        report = Report("ho\x1bst\x07\nname", plates, Meter(score=50, label="bone"))
        plain = render_text(report, color=False)
        self.assertNotIn("\x1b", plain)
        self.assertNotIn("\x07", plain)
        self.assertNotIn("\x9b", plain)
        self.assertNotIn("\x08", plain)
        lines = plain.split("\n")
        self.assertEqual(len(lines), len(plain.splitlines()))
        self.assertTrue(all(len(line) == WIDTH for line in lines), [len(line) for line in lines])

        colored = render_text(report, color=True)
        stripped = re.sub(r"\x1b\[[0-9;]*m", "", colored)
        self.assertNotIn("\x1b", stripped)
        self.assertTrue(all(len(line) == WIDTH for line in stripped.split("\n")))

    def test_meter_bar_keeps_fixed_width_for_out_of_range_scores(self):
        for score in (-50, 150):
            report = Report("local", [], Meter(score=score, label="bone"))
            text = render_text(report, color=False)
            bar = re.search(r"\[([#:]+)\]", text)
            self.assertIsNotNone(bar)
            self.assertEqual(len(bar.group(1)), 20)
            self.assertTrue(all(len(line) == WIDTH for line in text.split("\n")))
