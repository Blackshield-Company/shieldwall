import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from shieldwall.config import (
    allowlist_from_config,
    default_config_path,
    load_config,
    secrets_path,
    serve_settings,
    ssh_settings,
)


class LoadConfigTests(unittest.TestCase):
    def test_default_path_missing_existing_and_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "config" / "config.toml"
            with patch("shieldwall.config.default_config_path", return_value=candidate):
                self.assertEqual(load_config(None), {})
                candidate.parent.mkdir()
                candidate.write_text('x = 1\n[ports]\nallow = ["22/tcp"]\n', encoding="utf-8")
                self.assertEqual(load_config(None), {"x": 1, "ports": {"allow": ["22/tcp"]}})
                self.assertEqual(load_config(str(candidate))["x"], 1)
            self.assertEqual(default_config_path(), Path.home() / ".config" / "shieldwall" / "config.toml")

    def test_explicit_directory_and_invalid_toml_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                load_config(tmp)
            with patch("shieldwall.config.default_config_path", return_value=Path(tmp)):
                self.assertEqual(load_config(None), {})
            bad = Path(tmp) / "bad.toml"
            bad.write_text("[ports\nallow = [", encoding="utf-8")
            with self.assertRaises(tomllib.TOMLDecodeError):
                load_config(str(bad))

    def test_missing_explicit_path_error_names_path(self):
        target = Path(tempfile.gettempdir()) / "shieldwall-definitely-missing-dir-918273" / "config.toml"
        with self.assertRaises(FileNotFoundError) as ctx:
            load_config(str(target))
        self.assertIn(str(target), str(ctx.exception))


class SectionSettingTests(unittest.TestCase):
    def test_none_sections_use_defaults_and_non_table_cfg_rejected(self):
        self.assertEqual(ssh_settings({"ssh": None}), (20, 10))
        self.assertEqual(serve_settings({"serve": None}), ("127.0.0.1", 8787))
        self.assertEqual(secrets_path({"secrets": None}), ".")
        self.assertFalse(allowlist_from_config({"ports": None}).configured)
        for fn in (ssh_settings, serve_settings, secrets_path, allowlist_from_config):
            with self.subTest(fn=fn.__name__):
                with self.assertRaises(ValueError):
                    fn([])

    def test_int_values_accept_signed_strings_and_clamp_ssh_minimums(self):
        self.assertEqual(ssh_settings({"ssh": {"last_n": " +4 ", "fail_broken": " -2 "}}), (4, 1))
        self.assertEqual(ssh_settings({"ssh": {"last_n": 0, "fail_broken": -5}}), (1, 1))
        self.assertEqual(serve_settings({"serve": {"host": "::1", "port": "+9000"}}), ("::1", 9000))
        for bad in (1.0, True, False, None, "1_0", "1.5", "", "  ", "0x10", [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ssh_settings({"ssh": {"last_n": bad}})
                with self.assertRaises(ValueError):
                    serve_settings({"serve": {"port": bad}})

    def test_secrets_and_serve_host_validation(self):
        self.assertEqual(secrets_path({}), ".")
        self.assertEqual(secrets_path({"secrets": {"path": ""}}), ".")
        self.assertEqual(secrets_path({"secrets": {"path": "./dir"}}), "./dir")
        for bad in (0, False, ["x"], Path("x")):
            with self.assertRaises(ValueError):
                secrets_path({"secrets": {"path": bad}})
        for bad in (123, None, True, ["127.0.0.1"]):
            with self.assertRaises(ValueError):
                serve_settings({"serve": {"host": bad}})


class AllowlistTests(unittest.TestCase):
    def test_port_boundaries_and_forms(self):
        allow = allowlist_from_config(
            {
                "ports": {
                    "allow": (0, "65535", {"port": "080", "proto": "tcp"}, {"port": 443, "proto": " TCP "}, {"port": 53, "proto": None}),
                    "proto": {" UDP ": ["5353"]},
                }
            }
        )
        self.assertTrue(allow.configured)
        self.assertTrue(allow.allows("tcp", 0))
        self.assertTrue(allow.allows("udp", 0))
        self.assertTrue(allow.allows("tcp", 65535))
        self.assertTrue(allow.allows("tcp", 80))
        self.assertFalse(allow.allows("udp", 80))
        self.assertFalse(allow.allows("udp", 443))
        self.assertTrue(allow.allows("tcp", 443))
        self.assertTrue(allow.allows("udp", 53))
        self.assertTrue(allow.allows("tcp", 53))
        self.assertTrue(allow.allows("udp", 5353))
        self.assertFalse(allow.allows("tcp", 5353))

    def test_configured_flag_from_proto_map_and_rejections(self):
        empty_proto = allowlist_from_config({"ports": {"proto": {"tcp": ()}}})
        self.assertTrue(empty_proto.configured)
        self.assertFalse(empty_proto.allows("tcp", 22))
        self.assertFalse(allowlist_from_config({"ports": {}}).configured)

        bad_cfgs = [
            {"ports": {"allow": [-1]}},
            {"ports": {"allow": [65536]}},
            {"ports": {"allow": ["+22"]}},
            {"ports": {"allow": [" 22/sctp "]}},
            {"ports": {"allow": [{"port": None}]}},
            {"ports": {"allow": [{"port": True}]}},
            {"ports": {"allow": [None]}},
            {"ports": {"proto": {"tcp": 22}}},
            {"ports": {"proto": {"sctp": [22]}}},
        ]
        for cfg in bad_cfgs:
            with self.subTest(cfg=cfg):
                with self.assertRaises(ValueError):
                    allowlist_from_config(cfg)
