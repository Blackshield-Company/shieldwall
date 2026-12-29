import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from shieldwall.commands import AUTH_LOG_PATHS, JOURNAL_UNITS, journal_argv
from shieldwall.model import Plate, unknown_plate
from shieldwall.runner import access_denied

# A login name can be empty or hold spaces, so the last "from" on the line is the address.
# Match the head and the last address separately to keep long lines linear in time.
_FAILED_HEAD = re.compile(r"\bFailed \S+ for ", re.IGNORECASE)
_ACCEPTED_HEAD = re.compile(r"\bAccepted \S+ for ", re.IGNORECASE)
_INVALID_HEAD = re.compile(r"\bInvalid user ", re.IGNORECASE)
_PAM_HEAD = re.compile(r"\(sshd:auth\): authentication failure;", re.IGNORECASE)
_FROM_PORT = re.compile(r"\bfrom (?P<addr>\S+) port \d+", re.IGNORECASE)
_FROM_ADDR = re.compile(r"\bfrom (?P<addr>\S+)", re.IGNORECASE)
_RHOST = re.compile(r"\brhost=(?P<addr>\S+)", re.IGNORECASE)
_REPEATED = re.compile(r"message repeated (\d+) times: \[")
_LOG_PREFIX = re.compile(r"^(?:[^\[\]]*?\s)?sshd(?:-\w+)?\[\d+\]:\s*")
_SSHD = re.compile(r"\bsshd(?:-\w+)?\[(\d+)\]")
_SYSTEMD = re.compile(r"\bsystemd\[\d+\]: ")
_MAX_REPEAT = 1000
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)")
_SYSLOG = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


@dataclass
class SSHEvent:
    kind: str
    address: str
    when: str = ""


def is_ssh_log(text: str) -> bool:
    return any(_SSHD.search(line) or line.strip() == "-- No entries --" for line in text.splitlines())


def _stamp(line: str) -> str:
    match = _ISO.match(line) or _SYSLOG.match(line)
    return match.group(1) if match else ""


def _last_match(pattern: re.Pattern, line: str) -> re.Match | None:
    last = None
    for match in pattern.finditer(line):
        last = match
    return last


def _auth_hit(line: str) -> tuple[str, str] | None:
    last = _last_match(_FROM_PORT, line)
    if last is not None:
        head = _FAILED_HEAD.search(line)
        if head and head.end() <= last.start():
            return "failed", last.group("addr")
        head = _ACCEPTED_HEAD.search(line)
        if head and head.end() <= last.start():
            return "accepted", last.group("addr")
    last = _last_match(_FROM_ADDR, line)
    if last is not None:
        head = _INVALID_HEAD.search(line)
        if head and head.end() <= last.start():
            return "invalid", last.group("addr")
    last = _last_match(_RHOST, line)
    if last is not None:
        head = _PAM_HEAD.search(line)
        if head and head.end() <= last.start():
            return "pam", last.group("addr")
    return None


def parse_ssh_log(text: str) -> list[SSHEvent]:
    found: list[tuple[str, tuple[str, str], int, str]] = []
    counts: dict[tuple[str, str], Counter] = {}
    for raw in text.splitlines():
        line = raw.strip()
        hit = _auth_hit(line)
        if hit is None:
            continue
        kind, addr = hit
        prefix = _LOG_PREFIX.match(line)
        repeated = _REPEATED.match(line, prefix.end() if prefix else 0)
        if repeated:
            digits = repeated.group(1).lstrip("0") or "0"
            times = _MAX_REPEAT if len(digits) > 4 else min(int(digits), _MAX_REPEAT)
        else:
            times = 1
        process = _SSHD.search(line)
        login = (process.group(1) if process else "", addr.rstrip(":"))
        counts.setdefault(login, Counter())[kind] += times
        found.append((kind, login, times, _stamp(line)))

    # One try can log up to three lines. The "Invalid user" and PAM lines only count
    # when that connection has no "Failed" line of its own.
    events: list[SSHEvent] = []
    for kind, login, times, when in found:
        if kind in ("invalid", "pam"):
            count = counts[login]
            stronger = "pam" if count["pam"] > count["invalid"] else "invalid"
            if count["failed"] or kind != stronger:
                continue
            kind = "failed"
        events.extend(SSHEvent(kind=kind, address=login[1], when=when) for _ in range(times))
    return events


def merge_logs(texts: list[str]) -> str:
    """Join the logs of units that can be two names for one service, without counting twice."""
    lines: list[str] = []
    for text in texts:
        seen = set(lines)
        lines.extend(line for line in text.splitlines() if line not in seen)
    return "\n".join(lines)


def read_auth_file(path: str, max_bytes: int = 262144) -> str:
    target = Path(path)
    size = target.stat().st_size
    with target.open("rb") as handle:
        if size > max_bytes:
            handle.seek(size - max_bytes)
            data = handle.read()
            newline = data.find(b"\n")
            if newline != -1:
                data = data[newline + 1 :]
        else:
            data = handle.read()
    return data.decode("utf-8", "replace")


def ssh_plate(events: list[SSHEvent], last_n: int, fail_broken: int, source: str) -> Plate:
    # Every login that was read counts. last_n only limits how many are listed.
    window = events[-last_n:] if last_n > 0 else events
    accepted = sum(1 for event in events if event.kind == "accepted")
    failed = sum(1 for event in events if event.kind == "failed")
    if failed >= fail_broken:
        status = "broken"
    elif failed > 0:
        status = "scored"
    else:
        status = "intact"
    if window:
        addr = window[-1].address
        detail = addr if len(addr) <= 14 else "see log"
    else:
        detail = "no events"
    evidence = [
        f"accepted: {accepted}",
        f"failed: {failed}",
        f"source: {source}",
    ]
    for event in window:
        stamp = f"{event.when} " if event.when else ""
        evidence.append(f"{stamp}{event.kind} {event.address}".strip())
    return Plate(
        name="ssh",
        status=status,
        headline=f"{failed} failed",
        detail=detail,
        evidence=evidence,
    )


def collect_ssh(runner, last_n: int = 20, fail_broken: int = 10, log_reader=None) -> Plate:
    logs: list[str] = []
    errors: list[str] = []
    readable = False
    journal_missing = False

    for unit in JOURNAL_UNITS:
        result = runner.run(journal_argv(unit))
        if result.not_found:
            journal_missing = True
            errors.append("journalctl not found")
            break
        if result.timed_out:
            errors.append(f"journalctl {unit} timed out")
            continue
        text = result.stdout or ""
        # A login name is up to the caller and can hold these words, so logins win over them.
        if access_denied(result) and not parse_ssh_log(text):
            errors.append(f"journalctl {unit}: permission denied")
            continue
        if result.returncode not in (0, None) and not text.strip():
            hint = (result.stderr or "").lower()
            if "no journal" in hint:
                errors.append("no journal files")
            continue
        # The unit's log can hold nothing but its starts and stops.
        if text.strip() and not (is_ssh_log(text) or _SYSTEMD.search(text) or parse_ssh_log(text)):
            errors.append(f"journalctl {unit}: no ssh lines in the output")
            continue
        if result.returncode == 0 or text.strip():
            readable = True
        logs.append(text)

    events = parse_ssh_log(merge_logs(logs))
    if events or (readable and not errors):
        return ssh_plate(events, last_n, fail_broken, "journal")

    reader = log_reader or read_auth_file
    file_error = None
    for path in AUTH_LOG_PATHS:
        try:
            text = reader(path)
        except FileNotFoundError:
            continue
        except PermissionError:
            file_error = f"permission denied: {path}"
            continue
        except OSError as exc:
            file_error = str(exc)
            continue
        if not is_ssh_log(text):
            file_error = f"no ssh lines in {path}"
            continue
        return ssh_plate(parse_ssh_log(text), last_n, fail_broken, path)

    if file_error:
        return unknown_plate("ssh", file_error, "logs unreadable")
    if journal_missing and not file_error:
        return unknown_plate("ssh", "no ssh log source", "no log")
    if errors:
        return unknown_plate("ssh", errors[0], "logs unreadable")
    return unknown_plate("ssh", "no ssh log source", "no log")
