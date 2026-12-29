import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shieldwall.collectors.secrets import (
    SecretHit,
    collect_secrets,
    find_rule,
    load_ignore,
    parse_secretsweep,
    path_ignored,
    scan_file,
    scan_tree,
    secrets_plate,
    stands_in,
    written_out,
)
from shieldwall.commands import secretsweep_argv
from tests.fakes import FakeRunner, canned

AWS_A = "AKIA" + "A" * 16
AWS_B = "AKIA" + "B" * 16


class RuleBoundaryTests(unittest.TestCase):
    def test_known_token_formats_and_boundaries(self):
        cases = [
            ("x ASIA" + "A" * 16, "aws-access-key"),
            ("x AKIA" + "A" * 15, None),
            ("x AKIA" + "A" * 17, None),
            ("x ghp_" + "a" * 35, None),
            ("x ghp_" + "a" * 36, "github-pat"),
            ("x gho_" + "b" * 36, "github-pat"),
            ("x ghs_" + "b" * 36, "github-pat"),
            ("x ghr_" + "b" * 36, "github-pat"),
            ("x xoxb-" + "1" * 9, None),
            ("x xoxb-" + "1" * 10, "slack-token"),
            ("x xoxp-abcdef123456", "slack-token"),
            ("x rk_live_" + "a" * 15, None),
            ("x rk_live_" + "a" * 16, "stripe-live-key"),
            ("x AIza" + "A" * 34, None),
            ("x AIza" + "A" * 35, "google-api-key"),
            ("x npm_" + "a" * 35, None),
            ("x npm_" + "a" * 36, "npm-token"),
            ("x sk-" + "a" * 19, None),
            ("x sk-" + "a" * 20, "ai-service-key"),
            ("-----BEGIN PRIVATE KEY-----", "private-key"),
            ("-----BEGIN RSA PRIVATE KEY-----", "private-key"),
            ("-----BEGIN PRIVATE KEY BLOCK-----", "private-key"),
        ]
        for line, expected in cases:
            with self.subTest(line=line[:24]):
                self.assertEqual(find_rule(line), expected)

    def test_url_password_boundaries_and_rule_priority(self):
        self.assertEqual(written_out("db://user:abc@host/db"), "url-password")
        self.assertIsNone(written_out("db://user:ab@host/db"))
        self.assertIsNone(written_out("u://user:abc@host/db"))
        self.assertEqual(find_rule(AWS_A + " DB_PASSWORD=hunter2hunter2"), "aws-access-key")

    def test_quoted_and_bare_stand_ins_differ(self):
        self.assertEqual(find_rule('password = "get_token()"'), "hardcoded-secret")
        self.assertIsNone(find_rule("password = get_token()"))
        self.assertTrue(stands_in("$API_TOKEN", False))
        self.assertFalse(stands_in("$api_token", False))
        self.assertFalse(stands_in("get_token()", True))
        self.assertTrue(stands_in("get_token()", False))
        self.assertEqual(written_out('password = "abcdefgh123'), "hardcoded-secret")
        self.assertEqual(written_out("token: abcdefgh123", in_code=True), None)
        self.assertEqual(written_out("token: abcdefgh123", in_code=False), "hardcoded-secret")


class BuiltinScanTests(unittest.TestCase):
    def test_scan_file_dedupes_rule_ids_and_reports_relative_posix_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            sub.mkdir()
            target = sub / "notes.txt"
            target.write_text(
                f"clean\n{AWS_A}\n{AWS_B}\n" + "ghp_" + "a" * 36 + "\n" + AWS_A + "\n",
                encoding="utf-8",
            )
            hits = scan_file(target, root)
            self.assertEqual(
                [(h.path, h.rule_id, h.line) for h in hits],
                [("sub/notes.txt", "aws-access-key", 2), ("sub/notes.txt", "github-pat", 4)],
            )

    def test_scan_file_skips_extensions_binary_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            png = root / "image.PNG"
            png.write_text(AWS_A + "\n", encoding="utf-8")
            self.assertEqual(scan_file(png, root), [])

            binary = root / "data.txt"
            binary.write_bytes(b"\x00" * 10 + AWS_A.encode() + b"\n")
            self.assertEqual(scan_file(binary, root), [])

            exact = root / "exact.txt"
            exact.write_bytes((AWS_A + " " * 20).encode())
            self.assertEqual(exact.stat().st_size, 40)
            over = root / "over.txt"
            over.write_bytes((AWS_A + " " * 21).encode())
            with patch("shieldwall.collectors.secrets.MAX_BYTES", 40):
                self.assertEqual(len(scan_file(exact, root)), 1)
                self.assertEqual(scan_file(over, root), [])

    def test_env_files_allow_unquoted_but_code_files_need_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("password = hunter2hunter2\n", encoding="utf-8")
            (root / ".env").write_text("password = hunter2hunter2\n", encoding="utf-8")
            hits, truncated = scan_tree(root)
            self.assertFalse(truncated)
            self.assertEqual([(h.path, h.rule_id) for h in hits], [(".env", "hardcoded-secret")])

    def test_load_ignore_and_pattern_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(load_ignore(root), [])
            (root / ".shieldwallignore").write_text(
                "\n   # comment\n  *.log  \n\ncache/\n", encoding="utf-8"
            )
            self.assertEqual(load_ignore(root), ["*.log", "cache/"])

        self.assertTrue(path_ignored("sub/.shieldwallignore", []))
        self.assertTrue(path_ignored("logs\\a.log", ["*.log"]))
        self.assertTrue(path_ignored("build/a.txt", ["build"]))
        self.assertFalse(path_ignored("buildout/a.txt", ["build"]))
        self.assertTrue(path_ignored("sub/cache", ["cache/"]))
        self.assertFalse(path_ignored("cache.log", ["cache/"]))

    def test_root_dotfiles_keep_their_leading_dot(self):
        self.assertTrue(path_ignored(".env", [".env"]))
        self.assertTrue(path_ignored("./.env", [".env"]))
        self.assertTrue(path_ignored("././.env", [".env"]))
        self.assertTrue(path_ignored(".shieldwallignore", []))
        self.assertFalse(path_ignored(".env", []))
        self.assertTrue(path_ignored("./build/a.txt", ["build"]))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".shieldwallignore").write_text(".env\n", encoding="utf-8")
            (root / ".env").write_text(AWS_A + "\n", encoding="utf-8")
            hits, truncated = scan_tree(root)
            self.assertFalse(truncated)
            self.assertEqual(hits, [])

    def test_scan_tree_prunes_nested_skip_and_ignore_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".shieldwallignore").write_text("ignored/\ncache/\n", encoding="utf-8")
            for rel in ("node_modules", ".venv", "sub/cache", "sub/ignored"):
                d = root / rel
                d.mkdir(parents=True, exist_ok=True)
                (d / "secret.env").write_text(f"AWS={AWS_A}\n", encoding="utf-8")
            (root / "cache.log").write_text(AWS_A + "\n", encoding="utf-8")
            hits, truncated = scan_tree(root)
            self.assertFalse(truncated)
            self.assertEqual([h.path for h in hits], ["cache.log"])

    def test_single_file_root_and_missing_path_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "single.env"
            target.write_text(AWS_A + "\n", encoding="utf-8")
            hits, truncated = scan_tree(target)
            self.assertFalse(truncated)
            self.assertEqual(hits[0].path, "single.env")

            plate = collect_secrets(FakeRunner({}), str(target), which=lambda _n: None)
            self.assertEqual(plate.status, "broken")
            self.assertEqual(plate.evidence[0], "single.env:1 aws-access-key")

            missing = str(Path(tmp) / "absent")
            with self.assertRaises(FileNotFoundError):
                scan_tree(Path(missing))
            plate = collect_secrets(FakeRunner({}), missing, which=lambda _n: None)
            self.assertEqual(plate.status, "unknown")
            self.assertEqual(plate.detail, "no path")
            self.assertEqual(plate.error, f"scan path not found: {missing}")

    def test_truncation_with_zero_hits_unknown_and_with_hits_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("clean one\n", encoding="utf-8")
            (root / "b.txt").write_text("clean two\n", encoding="utf-8")
            with patch("shieldwall.collectors.secrets.MAX_FILES", 1):
                plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual((plate.status, plate.detail), ("unknown", "truncated"))
            self.assertEqual(plate.error, "scan truncated before completion")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.env").write_text(AWS_A + "\n", encoding="utf-8")
            (root / "b.env").write_text(AWS_A + "\n", encoding="utf-8")
            with patch("shieldwall.collectors.secrets.MAX_FILES", 1):
                plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual(plate.status, "broken")
            self.assertEqual(plate.headline, "1 hits")
            self.assertEqual(plate.evidence[1:], ["scan truncated", "scanner: builtin"])
            self.assertTrue(plate.evidence[0].endswith(":1 aws-access-key"))

    def test_unreadable_file_is_unknown_when_no_secrets_were_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("nothing sensitive\n", encoding="utf-8")
            with patch.object(Path, "open", side_effect=PermissionError("denied")):
                plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual((plate.status, plate.detail), ("unknown", "unreadable"))
            self.assertIn("could not read", plate.error or "")

    def test_unreadable_directory_is_unknown_when_no_secrets_were_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fail_to_list(*_args, **kwargs):
                onerror = kwargs.get("onerror")
                if onerror is not None:
                    onerror(PermissionError("denied"))
                return iter(())

            with patch("shieldwall.collectors.secrets.os.walk", side_effect=fail_to_list):
                plate = collect_secrets(FakeRunner({}), tmp, which=lambda _n: None)
            self.assertEqual((plate.status, plate.detail), ("unknown", "unreadable"))
            self.assertIn("could not read", plate.error or "")

    def test_unreadable_file_does_not_hide_secret_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secret.env").write_text(AWS_A + "\n", encoding="utf-8")
            (root / "blocked.txt").write_text("clean\n", encoding="utf-8")
            original_open = Path.open

            def deny_one(path, *args, **kwargs):
                if path.name == "blocked.txt":
                    raise PermissionError("denied")
                return original_open(path, *args, **kwargs)

            with patch.object(Path, "open", new=deny_one):
                plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual(plate.status, "broken")
            self.assertIn("secret.env:1 aws-access-key", plate.evidence)
            self.assertIn("could not read", "\n".join(plate.evidence))

    def test_scan_tree_permission_and_oserror_mapped_by_collect(self):
        with patch("shieldwall.collectors.secrets.scan_tree", side_effect=PermissionError()):
            p = collect_secrets(FakeRunner({}), "target-dir", which=lambda _n: None)
        self.assertEqual((p.status, p.error, p.detail), ("unknown", "permission denied: target-dir", "unreadable"))
        with patch("shieldwall.collectors.secrets.scan_tree", side_effect=OSError("io failure")):
            p = collect_secrets(FakeRunner({}), "target-dir", which=lambda _n: None)
        self.assertEqual((p.status, p.error, p.detail), ("unknown", "io failure", "unreadable"))


class SecretsweepAndPlateTests(unittest.TestCase):
    def test_parse_secretsweep_key_priority_and_row_filtering(self):
        import json

        payload = {
            "findings": [
                {"path": "a.py", "file": "b.py", "rule_id": "r1", "rule": "r2", "line": "7"},
                {"filename": "c.py", "check_id": "r3", "line": None},
                {"file": "d.py", "check": "r4", "line": "bad"},
                "not a dict",
                None,
                {"path": "missing-rule"},
                {"rule": "missing-path"},
            ],
            "results": [{"path": "ignored.py", "rule_id": "x"}],
        }
        hits = parse_secretsweep(json.dumps(payload))
        self.assertEqual(
            [(h.path, h.rule_id, h.line) for h in hits],
            [("a.py", "r1", 7), ("c.py", "r3", None), ("d.py", "r4", None)],
        )
        self.assertEqual(parse_secretsweep('{"results": [{"id": "x", "path": "p"}]}')[0].rule_id, "x")
        self.assertEqual(parse_secretsweep('{"hits": [{"rule": "y", "file": "f"}]}')[0].rule_id, "y")
        for bad_root in ('"string"', "123"):
            with self.assertRaises(ValueError):
                parse_secretsweep(bad_root)

    def test_secrets_plate_line_zero_cap_and_detail_length(self):
        hits = [SecretHit("a", "r", 0), SecretHit("b", "r", 12)]
        plate = secrets_plate(hits, "/tmp/root", "builtin")
        self.assertEqual(plate.evidence[:2], ["a r", "b:12 r"])
        self.assertEqual(plate.detail, "root")

        many = [SecretHit(f"f{i}", "r", i + 1) for i in range(55)]
        capped = secrets_plate(many, "/" + "z" * 30, "builtin")
        self.assertEqual(capped.headline, "55 hits")
        self.assertEqual(capped.detail, "z" * 14)
        self.assertEqual(len(capped.evidence), 52)
        self.assertEqual(capped.evidence[0], "f0:1 r")
        self.assertEqual(capped.evidence[50:], ["5 more hits", "scanner: builtin"])

    def test_secretsweep_not_found_falls_back_but_timeout_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secret.env").write_text(AWS_A + "\n", encoding="utf-8")
            sargv = secretsweep_argv(str(root))
            runner = FakeRunner({tuple(sargv): canned(sargv, not_found=True)})
            plate = collect_secrets(runner, str(root), which=lambda _n: "/bin/secretsweep")
            self.assertEqual(plate.status, "broken")
            self.assertIn("scanner: builtin", plate.evidence)
            self.assertEqual(runner.calls, [tuple(sargv)])

            timed_runner = FakeRunner(
                {tuple(sargv): canned(sargv, timed_out=True)}
            )
            plate = collect_secrets(timed_runner, str(root), which=lambda _n: "/bin/secretsweep")
            self.assertEqual((plate.status, plate.error, plate.detail), ("unknown", "secretsweep timed out", "secretsweep"))

    def test_secretsweep_json_parse_errors_on_clean_exit(self):
        for payload in ("not json at all", '{"findings": "oops"}'):
            with self.subTest(payload=payload):
                argv = secretsweep_argv(".")
                runner = FakeRunner({tuple(argv): canned(argv, payload, returncode=0)})
                plate = collect_secrets(runner, ".", which=lambda _n: "/bin/secretsweep")
                self.assertEqual((plate.status, plate.error), ("unknown", "secretsweep JSON unreadable"))
