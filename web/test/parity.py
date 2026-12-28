"""Run the page's own cases through the Python program.

Reads a JSON list of [area, name, input] on stdin and prints one status per
case. Each input is handed to the collector as the output of the command it came
from, so the whole path is tested and not only the parsing.
"""

import json
import sys
import tempfile
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shieldwall import commands  # noqa: E402
from shieldwall.report import collect_report  # noqa: E402
from tests.fakes import FakeRunner, canned, missing_log  # noqa: E402


def firewall_outputs(text: str) -> dict:
    low = text.lower()
    if "table " in low:
        return {tuple(commands.NFT_ARGV): canned(commands.NFT_ARGV, text)}
    if "target:" in low:
        return {
            tuple(commands.FIREWALLD_STATE_ARGV): canned(commands.FIREWALLD_STATE_ARGV, "running\n"),
            tuple(commands.FIREWALLD_LIST_ARGV): canned(commands.FIREWALLD_LIST_ARGV, text),
        }
    if "firewalld" in low:
        return {
            tuple(commands.FIREWALLD_STATE_ARGV): canned(
                commands.FIREWALLD_STATE_ARGV, stderr=text, returncode=252
            )
        }
    code = 0 if "status:" in low else 127
    return {
        tuple(argv): canned(argv, text, returncode=code)
        for argv in (commands.UFW_STATUS_ARGV, commands.UFW_VERBOSE_ARGV)
    }


def updates_outputs(text: str) -> dict:
    low = text.lower()
    if "listing" in low:
        return {tuple(commands.APT_ARGV): canned(commands.APT_ARGV, text)}
    if " -> " in text:
        return {tuple(commands.CHECKUPDATES_ARGV): canned(commands.CHECKUPDATES_ARGV, text)}
    if "error" in low or "not found" in low:
        code = 1
    else:
        code = 100 if ".x86_64" in low else 0  # dnf says 100 when updates are waiting
    return {tuple(commands.DNF_ARGV): canned(commands.DNF_ARGV, text, returncode=code)}


def ssh_outputs(text: str) -> dict:
    out = {}
    for unit in commands.JOURNAL_UNITS:
        argv = commands.journal_argv(unit)
        # journalctl prints its hint about missing permissions on stderr
        hint, mark, log = text.rpartition("all messages.\n")
        out[tuple(argv)] = canned(argv, log, hint + mark)
    return out


def ports_config(text: str) -> dict:
    if "=" in text:
        return tomllib.loads(text)
    return {"ports": {"allow": [item for item in text.replace(",", " ").split()]}}


def status(area: str, given: dict) -> str:
    outputs, config = {}, {}
    text = given.get(area, "")
    if area == "firewall":
        outputs = firewall_outputs(text)
    elif area == "ports":
        outputs = {tuple(commands.SS_ARGV): canned(commands.SS_ARGV, text)}
        config = ports_config(given.get("allow", ""))
    elif area == "ssh":
        outputs = ssh_outputs(text)
    elif area == "updates":
        outputs = updates_outputs(text)
    with tempfile.TemporaryDirectory() as tmp:
        if area == "secrets":
            (Path(tmp) / ".env").write_text(text, encoding="utf-8")
        config["secrets"] = {"path": tmp}
        report = collect_report(
            config,
            FakeRunner(outputs),
            proc_reader=lambda: {},
            log_reader=missing_log,
            which=lambda _name: None,
        )
    return next(plate.status for plate in report.plates if plate.name == area)


def main() -> None:
    answers = []
    for area, _name, given, *_ in json.load(sys.stdin):
        try:
            answers.append(status(area, given))
        except Exception as exc:  # a crash is an answer too, and a wrong one
            answers.append(f"crash: {type(exc).__name__}")
    print(json.dumps(answers))


if __name__ == "__main__":
    main()
