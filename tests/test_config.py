import tempfile
import unittest
from pathlib import Path

from shieldwall.config import (
    allowlist_from_config,
    load_config,
    secrets_path,
    serve_settings,
    ssh_settings,
)


class ConfigTests(unittest.TestCase):
    def test_tomllib_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(
                "\n".join(
                    [
                        "[ports]",
                        "allow = [22, \"80/tcp\"]",
                        "",
                        "[ports.proto]",
                        "udp = [53]",
                        "",
                        "[ssh]",
                        "last_n = 5",
                        "fail_broken = 3",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            cfg = load_config(str(path))
            allow = allowlist_from_config(cfg)
            self.assertTrue(allow.configured)
            self.assertTrue(allow.allows("tcp", 22))
            self.assertTrue(allow.allows("udp", 22))
            self.assertTrue(allow.allows("tcp", 80))
            self.assertFalse(allow.allows("udp", 80))
            self.assertTrue(allow.allows("udp", 53))
            self.assertEqual(ssh_settings(cfg), (5, 3))

    def test_missing_explicit_config(self):
        with self.assertRaises(FileNotFoundError):
            load_config("/tmp/shieldwall-no-such-config.toml")

    def test_empty_config_allowlist(self):
        allow = allowlist_from_config({})
        self.assertFalse(allow.configured)
        self.assertFalse(allow.allows("tcp", 22))

    def test_allowlist_rejects_wrong_types_and_malformed_items(self):
        for cfg in (
            {"ports": "oops"},
            {"ports": {"allow": "22"}},
            {"ports": {"allow": 22}},
            {"ports": {"proto": {"udp": "53"}}},
            {"ports": {"proto": "udp"}},
            {"ports": {"allow": [True]}},
            {"ports": {"allow": [22.5]}},
            {"ports": {"allow": ["2_2"]}},
            {"ports": {"allow": ["22/"]}},
            {"ports": {"allow": ["22/tcp/bogus"]}},
        ):
            with self.assertRaises(ValueError, msg=repr(cfg)):
                allowlist_from_config(cfg)

    def test_allowlist_trims_dict_proto(self):
        allow = allowlist_from_config({"ports": {"allow": [{"port": "22", "proto": " TCP "}]}})
        self.assertTrue(allow.allows("tcp", 22))
        self.assertFalse(allow.allows("udp", 22))

    def test_section_settings_validate_types(self):
        for bad in ("x", [], 3):
            with self.assertRaises(ValueError):
                ssh_settings({"ssh": bad})
            with self.assertRaises(ValueError):
                secrets_path({"secrets": bad})
            with self.assertRaises(ValueError):
                serve_settings({"serve": bad})
        for bad_last in ("abc", True, None, 1.5):
            with self.assertRaises(ValueError, msg=repr(bad_last)):
                ssh_settings({"ssh": {"last_n": bad_last}})
        with self.assertRaises(ValueError):
            secrets_path({"secrets": {"path": ["x"]}})
        for bad_port in ("abc", True, 8787.5):
            with self.assertRaises(ValueError, msg=repr(bad_port)):
                serve_settings({"serve": {"port": bad_port}})
        self.assertEqual(serve_settings({"serve": {"port": "9000"}}), ("127.0.0.1", 9000))
