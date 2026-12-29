import json
import os
import tempfile
import unittest
from pathlib import Path

from shieldwall.collectors.secrets import collect_secrets, find_rule, parse_secretsweep
from shieldwall.commands import secretsweep_argv
from shieldwall.model import DISCLAIMER
from shieldwall.render import render_text
from shieldwall.report import collect_report
from tests.fakes import FakeRunner, canned

EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB = "ghp_" + ("a" * 36)
PASSWORD = "example-secret-value"
PRIVATE = "-----BEGIN OPENSSH PRIVATE KEY-----"


FAKE = "hunter2" * 2

WRITTEN_OUT = (
    (f"DB_PASSWORD={FAKE}", "hardcoded-secret"),
    (f'DB_PASSWORD="{FAKE}"', "hardcoded-secret"),
    (f"DB_PASS={FAKE}", "hardcoded-secret"),
    (f"      POSTGRES_PASSWORD: {FAKE}", "hardcoded-secret"),
    (f'{{"password": "{FAKE}"}}', "hardcoded-secret"),
    ("SECRET_KEY_BASE=0a1b2c3d4e5f60718293", "hardcoded-secret"),
    ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "hardcoded-secret"),
    ("ADMIN_PASSWORD=$ecureP4ss99", "hardcoded-secret"),
    ("ADMIN_PASSWORD=!MyPassw0rd", "hardcoded-secret"),
    ("ADMIN_PASSWORD=abc(def)123", "hardcoded-secret"),
    (f"DATABASE_URL=postgres://app:{FAKE}@db:5432/app", "url-password"),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "private-key"),
    ("x: github_pat_" + "a" * 59, "github-pat"),
    ("x: glpat-" + "a" * 20, "gitlab-token"),
    ("x: sk_live_" + "a" * 24, "stripe-live-key"),
    ("x: npm_" + "a" * 36, "npm-token"),
)

KEPT_ELSEWHERE = (
    'DB_PASSWORD="${DB_PASSWORD}"',
    "API_KEY=${API_KEY}",
    "DB_PASSWORD=${DB_PASSWORD:?Variable not set}",
    "POSTGRES_PASSWORD_FILE: /run/secrets/db",
    'password: "{{ vault_db_password }}"',
    "DB_URL=postgres://app:${DB_PASSWORD}@db/app",
    "TOKEN_TTL=360000000",
    "secret: <your-secret-here>",
    "password = get_password()",
    "password = request.form['password']",
    "token = process.env.API_TOKEN",
    'token: "https://example.com/oauth/token"',
    "ssl_private_key: ./server.key",
    "password: !vault |",
    '"Revoke token": "Remove access"',
    'label = shown ? "Hide password" : "Show password"',
)


class SecretTests(unittest.TestCase):
    def test_written_out_secrets(self):
        for line, rule_id in WRITTEN_OUT:
            self.assertEqual(find_rule(line), rule_id, line)

    def test_references_are_not_secrets(self):
        for line in KEPT_ELSEWHERE:
            self.assertIsNone(find_rule(line), line)

    def test_source_code_needs_a_quoted_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("password = password_from_user\n", encoding="utf-8")
            plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual(plate.status, "intact")
            (root / "app.py").write_text(f"DB_PASSWORD = '{FAKE}'\n", encoding="utf-8")
            plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual(plate.evidence[0], "app.py:1 hardcoded-secret")
            self.assertNotIn(FAKE, json.dumps(plate.to_dict()))

    def test_builtin_redacts_and_honors_ignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".shieldwallignore").write_text("# comment\n\nsecret.txt\nskipme/\n", encoding="utf-8")
            (root / "ok.py").write_text(f"token = '{EXAMPLE_KEY}'\n", encoding="utf-8")
            (root / "secret.txt").write_text(EXAMPLE_KEY + "\n", encoding="utf-8")
            skipped = root / "skipme"
            skipped.mkdir()
            (skipped / "key.txt").write_text(PRIVATE + "\nnot-a-real-key\n", encoding="utf-8")
            git = root / ".git"
            git.mkdir()
            (git / "hidden.txt").write_text(GITHUB + "\n", encoding="utf-8")
            (root / ".env").write_text(f'password = "{PASSWORD}"\n', encoding="utf-8")
            runner = FakeRunner({})
            plate = collect_secrets(runner, str(root), which=lambda _name: None)
            blob = json.dumps(plate.to_dict())
            self.assertEqual(runner.calls, [])
            self.assertEqual(plate.status, "broken")
            self.assertIn("ok.py", blob)
            self.assertIn("aws-access-key", blob)
            self.assertIn(".env", blob)
            self.assertIn("hardcoded-secret", blob)
            self.assertNotIn("secret.txt", blob)
            self.assertNotIn("skipme", blob)
            self.assertNotIn(".git", blob)
            for secret in (EXAMPLE_KEY, GITHUB, PASSWORD, PRIVATE, "not-a-real-key"):
                self.assertNotIn(secret, blob)
            rendered = render_text(
                collect_report(
                    {"secrets": {"path": str(root)}},
                    runner,
                    proc_reader=lambda: {},
                    log_reader=self._missing,
                    which=lambda _n: None,
                ),
                color=False,
            )
            self.assertIn(DISCLAIMER, rendered)
            for secret in (EXAMPLE_KEY, GITHUB, PASSWORD, PRIVATE):
                self.assertNotIn(secret, rendered)

    def test_scan_output_has_path_and_rule_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f"# {EXAMPLE_KEY}\n", encoding="utf-8")
            plate = collect_secrets(FakeRunner({}), str(root), which=lambda _n: None)
            self.assertEqual(plate.evidence[0], "app.py:1 aws-access-key")
            self.assertNotIn(EXAMPLE_KEY, plate.evidence[0])

    def test_zero_hits_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            plate = collect_secrets(FakeRunner({}), tmp, which=lambda _n: None)
            self.assertEqual(plate.status, "intact")

    def test_missing_path_unknown(self):
        plate = collect_secrets(FakeRunner({}), "/tmp/shieldwall-missing-scan-path", which=lambda _n: None)
        self.assertEqual(plate.status, "unknown")
        self.assertNotEqual(plate.status, "intact")

    def test_secretsweep_json_strips_values(self):
        path = "/tmp/proj"
        payload = {
            "findings": [
                {
                    "path": "src/app.py",
                    "rule_id": "aws-access-key",
                    "line": 4,
                    "secret": EXAMPLE_KEY,
                    "match": "supersecretvalue",
                    "value": PASSWORD,
                }
            ]
        }
        argv = secretsweep_argv(path)
        runner = FakeRunner({tuple(argv): canned(argv, json.dumps(payload), returncode=1)})
        plate = collect_secrets(runner, path, which=lambda _n: "/usr/bin/secretsweep")
        blob = json.dumps(plate.to_dict())
        self.assertEqual(plate.status, "broken")
        self.assertIn("src/app.py:4 aws-access-key", plate.evidence)
        self.assertEqual(runner.calls, [tuple(argv)])
        self.assertEqual(argv, ["secretsweep", "scan", path, "--format", "json"])
        for secret in (EXAMPLE_KEY, "supersecretvalue", PASSWORD):
            self.assertNotIn(secret, blob)

    def test_secretsweep_parser_ignores_secret_fields(self):
        hits = parse_secretsweep(
            json.dumps([{"file": "a.env", "rule": "github-pat", "snippet": GITHUB}])
        )
        self.assertEqual(hits[0].path, "a.env")
        self.assertEqual(hits[0].rule_id, "github-pat")
        self.assertNotIn(GITHUB, hits[0].path + hits[0].rule_id)

    def test_secretsweep_bad_json_unknown(self):
        path = "."
        argv = secretsweep_argv(path)
        runner = FakeRunner({tuple(argv): canned(argv, "not-json", returncode=2)})
        plate = collect_secrets(runner, path, which=lambda _n: "/usr/bin/secretsweep")
        self.assertEqual(plate.status, "unknown")

    def test_secretsweep_non_list_findings_is_unknown_not_a_crash(self):
        path = "."
        argv = secretsweep_argv(path)
        for payload in (
            '{"findings": null}',
            '{"findings": "oops"}',
            '{"results": 5}',
            '{"hits": {"a": 1}}',
            '{"findings": {"path": "a"}}',
        ):
            with self.subTest(payload=payload):
                for code in (0, 1):
                    runner = FakeRunner(
                        {tuple(argv): canned(argv, payload, returncode=code)}
                    )
                    plate = collect_secrets(
                        runner, path, which=lambda _n: "/usr/bin/secretsweep"
                    )
                    self.assertEqual(plate.status, "unknown", (payload, code))
                    self.assertIsNotNone(plate.error)

    def test_secretsweep_exit_errors_and_missing_json_never_report_intact(self):
        path = "."
        argv = secretsweep_argv(path)
        cases = (
            ("", 1, "permission denied"),
            ("", 1, "scan failed"),
            ("", 0, "permission denied"),
            ("[]", 2, "boom"),
            ('{"findings": [{"path": "a.env", "rule_id": "x"}]}', 3, "boom"),
            ("[]", 1, ""),
            ('{"findings": []}', 1, ""),
        )
        for stdout, code, stderr in cases:
            with self.subTest(stdout=stdout, code=code, stderr=stderr):
                runner = FakeRunner(
                    {tuple(argv): canned(argv, stdout, stderr=stderr, returncode=code)}
                )
                plate = collect_secrets(
                    runner, path, which=lambda _n: "/usr/bin/secretsweep"
                )
                self.assertEqual(plate.status, "unknown")
                self.assertIsNotNone(plate.error)

    def test_secretsweep_clean_json_is_still_intact(self):
        path = "."
        argv = secretsweep_argv(path)
        for stdout in ("[]", '{"findings": []}', ""):
            runner = FakeRunner(
                {tuple(argv): canned(argv, stdout, returncode=0)}
            )
            plate = collect_secrets(runner, path, which=lambda _n: "/usr/bin/secretsweep")
            self.assertEqual(plate.status, "intact", stdout)

    def test_argv_keeps_path_as_one_argument(self):
        argv = secretsweep_argv("my path; echo injected")
        self.assertEqual(
            argv,
            ["secretsweep", "scan", "my path; echo injected", "--format", "json"],
        )

    def test_leading_dash_scan_path_is_not_passed_as_option(self):
        for raw in ("-cache", "--help", "./-data"):
            argv = secretsweep_argv(raw)
            self.assertEqual(argv[:2], ["secretsweep", "scan"])
            self.assertEqual(argv[3:], ["--format", "json"])
            self.assertFalse(argv[2].startswith("-"), argv)
            self.assertEqual(os.path.abspath(argv[2]), os.path.abspath(raw))

        expected = secretsweep_argv("-cache")
        runner = FakeRunner({tuple(expected): canned(expected, "[]", returncode=0)})
        plate = collect_secrets(runner, "./-cache", which=lambda _n: "/usr/bin/secretsweep")
        self.assertEqual(plate.status, "intact")
        self.assertEqual(runner.calls, [tuple(expected)])

    def _missing(self, _path):
        raise FileNotFoundError(_path)
