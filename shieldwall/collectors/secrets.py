import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from shieldwall.commands import secretsweep_argv
from shieldwall.model import Plate, unknown_plate
from shieldwall.runner import access_denied

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}
SKIP_EXT = {
    ".a",
    ".bz2",
    ".class",
    ".gif",
    ".gz",
    ".jar",
    ".jpeg",
    ".jpg",
    ".mp3",
    ".mp4",
    ".o",
    ".pdf",
    ".png",
    ".pyc",
    ".so",
    ".wasm",
    ".webp",
    ".woff",
    ".woff2",
    ".xz",
    ".zip",
}
# In source code only a quoted value is a secret: a bare word is the name of a variable.
CODE_EXT = {
    ".c",
    ".cc",
    ".cjs",
    ".cpp",
    ".cs",
    ".dart",
    ".ex",
    ".gd",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".lua",
    ".mjs",
    ".odin",
    ".php",
    ".pl",
    ".py",
    ".pyi",
    ".rb",
    ".rs",
    ".scala",
    ".svelte",
    ".swift",
    ".ts",
    ".tsx",
    ".vue",
    ".zig",
}
MAX_FILES = 5000
MAX_BYTES = 1_000_000

RULES = (
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{50,}")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}")),
    ("google-api-key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}")),
    ("ai-service-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
)
_SETTING = re.compile(r"\b([A-Za-z_][\w.-]{0,80})[\"']?\s{0,8}(?:=>|:=|[:=])\s{0,8}")
_SECRET_NAME = re.compile(
    r"(?:api[_-]?key|secret|secret[_-]?key(?:[_-]?base)?|passwd|password|passphrase"
    r"|[._-]pass|[._-]pwd|token|(?:access|auth|private|encryption)[_-]?key)$",
    re.IGNORECASE,
)
_SECRET_WORD = re.compile(r"key|secret|pass|pwd|token", re.IGNORECASE)
_URL_LOGIN = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:@/\"']{0,64}:([^\s@/\"']{3,200})@", re.IGNORECASE
)
_BARE_VALUE = re.compile(r"\S*")
# Values that point at a secret kept somewhere else, or are plainly a blank to fill in.
_STAND_IN = re.compile(
    r"""
    .*(?:\$\{|\$\(|\{\{)
    | \$[A-Z_][A-Z0-9_]*$
    | <.*>$ | \*+$ | [xX]+$ | [Yy]our[-_ ]
    | !(?:vault|Ref|Sub|GetAtt|secret|env)\b
    | https?://
    | (?:process\.env|os\.environ|env\.|var\.|secrets\.|vault:|ENC\[|arn:|file:)
    | (?:~|\.{1,2})/
    | /(?:run|etc|var|home|opt|usr|mnt|srv|root|tmp|secrets?|app|data|config)/
    """,
    re.VERBOSE,
)
_BARE_STAND_IN = re.compile(
    r"[A-Za-z_][\w.]*(?:\([^)]*\)?|\[[\"'][^\"']*[\"']\]?)$|(?:required|optional|disabled|undefined)$",
    re.IGNORECASE,
)

_RULE_KEYS = ("rule_id", "rule", "id", "check_id", "check")
_PATH_KEYS = ("path", "file", "filename")


@dataclass
class SecretHit:
    path: str
    rule_id: str
    line: int | None = None


def load_ignore(root: Path) -> list[str]:
    path = root / ".shieldwallignore"
    if not path.is_file():
        return []
    patterns: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def path_ignored(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    base = rel.rsplit("/", 1)[-1]
    if not rel or rel == ".shieldwallignore" or base == ".shieldwallignore":
        return True
    for raw in patterns:
        pat = raw.strip()
        if not pat or pat.startswith("#"):
            continue
        dir_only = pat.endswith("/")
        pat = pat.rstrip("/")
        if not pat:
            continue
        if dir_only:
            if rel == pat or rel.startswith(pat + "/") or base == pat:
                return True
            continue
        if fnmatch_path(rel, pat) or fnmatch_path(base, pat) or rel.startswith(pat + "/"):
            return True
    return False


def fnmatch_path(value: str, pat: str) -> bool:
    import fnmatch

    return fnmatch.fnmatch(value, pat)


def stands_in(value: str, quoted: bool) -> bool:
    if _STAND_IN.match(value):
        return True
    return not quoted and _BARE_STAND_IN.match(value) is not None


def _is_setting(line: str, match: re.Match) -> bool:
    """False for text that only looks like a secret's name and value."""
    start = match.start()
    if line.endswith("${", 0, start) and line.startswith("?", match.end()):
        return False  # ${DB_PASSWORD:?message}, a check that the variable is set
    # "Revoke token": "Remove access" is a sentence from a menu, not a setting's name.
    quote = line[match.end(1)]
    return quote not in ("'", '"') or line.endswith(quote, 0, start)


def written_out(line: str, in_code: bool = False) -> str | None:
    """The rule a line breaks by holding a secret's value, or None."""
    if "://" in line:
        for match in _URL_LOGIN.finditer(line):
            if not stands_in(match.group(1), True):
                return "url-password"
    if not _SECRET_WORD.search(line):
        return None
    for match in _SETTING.finditer(line):
        if not _SECRET_NAME.search(match.group(1)) or not _is_setting(line, match):
            continue
        quote = line[match.end() : match.end() + 1]
        quoted = quote in ("'", '"')
        if quoted:
            close = line.find(quote, match.end() + 1)
            value = line[match.end() + 1 : close if close >= 0 else len(line)]
        elif in_code:
            continue
        else:
            value = _BARE_VALUE.match(line, match.end()).group().rstrip(",;}]")
        if len(value) >= 8 and not stands_in(value, quoted):
            return "hardcoded-secret"
    return None


def find_rule(line: str, in_code: bool = False, rules=RULES) -> str | None:
    for rule_id, pattern in rules:
        if pattern.search(line):
            return rule_id
    return written_out(line, in_code)


def scan_file(path: Path, root: Path) -> list[SecretHit]:
    try:
        size = path.stat().st_size
    except OSError:
        if path.is_symlink():
            return []
        raise
    if size > MAX_BYTES or path.suffix.lower() in SKIP_EXT:
        return []
    try:
        with path.open("rb") as handle:
            sample = handle.read(8192)
            if b"\x00" in sample:
                return []
            rest = handle.read(MAX_BYTES)
    except OSError:
        if path.is_symlink():
            return []
        raise
    text = (sample + rest).decode("utf-8", "replace")
    rel = os.path.relpath(path, root).replace("\\", "/")
    hits: list[SecretHit] = []
    seen: set[str] = set()
    in_code = path.suffix.lower() in CODE_EXT
    rules = [rule for rule in RULES if rule[1].search(text)]
    for index, line in enumerate(text.splitlines(), start=1):
        rule_id = find_rule(line, in_code, rules)
        if rule_id and rule_id not in seen:
            hits.append(SecretHit(path=rel, rule_id=rule_id, line=index))
            seen.add(rule_id)
    return hits


def scan_tree(
    root: Path, unreadable: list[OSError] | None = None
) -> tuple[list[SecretHit], bool]:
    def record_error(exc: OSError) -> None:
        if unreadable is None:
            raise exc
        unreadable.append(exc)

    if not root.exists():
        raise FileNotFoundError(str(root))
    if root.is_file():
        try:
            return scan_file(root, root.parent), False
        except OSError as exc:
            record_error(exc)
            return [], False
    patterns = load_ignore(root)
    hits: list[SecretHit] = []
    scanned = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, onerror=record_error):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""
        kept = []
        for name in dirnames:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if name in SKIP_DIRS or path_ignored(rel, patterns):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if path_ignored(rel, patterns):
                continue
            scanned += 1
            if scanned > MAX_FILES:
                truncated = True
                return hits, truncated
            try:
                hits.extend(scan_file(Path(dirpath) / name, root))
            except OSError as exc:
                record_error(exc)
    return hits, truncated


def parse_secretsweep(text: str) -> list[SecretHit]:
    data = json.loads(text)
    if isinstance(data, dict):
        rows = data.get("findings", data.get("results", data.get("hits", [])))
    elif isinstance(data, list):
        rows = data
    else:
        raise ValueError("secretsweep JSON was not a list or object")
    if not isinstance(rows, list):
        raise ValueError("secretsweep findings was not a list")
    hits: list[SecretHit] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        path = ""
        for key in _PATH_KEYS:
            if row.get(key):
                path = str(row[key])
                break
        rule_id = ""
        for key in _RULE_KEYS:
            if row.get(key):
                rule_id = str(row[key])
                break
        if not path or not rule_id:
            continue
        line = row.get("line")
        try:
            line_no = int(line) if line is not None else None
        except (TypeError, ValueError):
            line_no = None
        hits.append(SecretHit(path=path, rule_id=rule_id, line=line_no))
    return hits


def secrets_plate(
    hits: list[SecretHit],
    root: str,
    source: str,
    truncated: bool = False,
    unreadable: bool = False,
) -> Plate:
    count = len(hits)
    if unreadable and count == 0:
        return unknown_plate(
            "secrets", "scan could not read some files or directories", "unreadable"
        )
    if truncated and count == 0:
        return unknown_plate("secrets", "scan truncated before completion", "truncated")
    status = "intact" if count == 0 else "broken"
    evidence: list[str] = []
    for hit in hits[:50]:
        if hit.line:
            evidence.append(f"{hit.path}:{hit.line} {hit.rule_id}")
        else:
            evidence.append(f"{hit.path} {hit.rule_id}")
    if count > 50:
        evidence.append(f"{count - 50} more hits")
    if count == 0:
        evidence.append(f"no hits in {root}")
    if truncated:
        evidence.append("scan truncated")
    if unreadable:
        evidence.append("scan could not read some files or directories")
    evidence.append(f"scanner: {source}")
    label = Path(root).name or str(root)
    return Plate(
        name="secrets",
        status=status,
        headline=f"{count} hits",
        detail=label[:14] or source,
        evidence=evidence,
    )


def collect_secrets(runner, path: str = ".", which=None) -> Plate:
    root = Path(path)
    lookup = which or shutil.which
    if lookup("secretsweep"):
        try:
            argv = secretsweep_argv(str(root))
        except ValueError as exc:
            return unknown_plate("secrets", str(exc), "bad path")
        result = runner.run(argv)
        if result.not_found:
            pass
        elif result.timed_out:
            return unknown_plate("secrets", "secretsweep timed out", "secretsweep")
        else:
            text = (result.stdout or "").strip()
            if access_denied(result) and (result.returncode not in (0, 1) or not text):
                return unknown_plate("secrets", "secretsweep: permission denied", "secretsweep")
            if result.returncode not in (0, 1):
                return unknown_plate(
                    "secrets",
                    f"secretsweep exited {result.returncode}",
                    "secretsweep",
                )
            if not text:
                if result.returncode == 0:
                    return secrets_plate([], str(root), "secretsweep")
                return unknown_plate("secrets", "secretsweep gave no JSON output", "secretsweep")
            try:
                hits = parse_secretsweep(text)
            except (json.JSONDecodeError, ValueError, TypeError):
                return unknown_plate("secrets", "secretsweep JSON unreadable", "secretsweep")
            if result.returncode == 1 and not hits:
                return unknown_plate(
                    "secrets", "secretsweep reported findings but listed none", "secretsweep"
                )
            return secrets_plate(hits, str(root), "secretsweep")
    unreadable: list[OSError] = []
    try:
        hits, truncated = scan_tree(root, unreadable)
    except FileNotFoundError:
        return unknown_plate("secrets", f"scan path not found: {path}", "no path")
    except PermissionError:
        return unknown_plate("secrets", f"permission denied: {path}", "unreadable")
    except OSError as exc:
        return unknown_plate("secrets", str(exc), "unreadable")
    return secrets_plate(
        hits, str(root), "builtin", truncated=truncated, unreadable=bool(unreadable)
    )
