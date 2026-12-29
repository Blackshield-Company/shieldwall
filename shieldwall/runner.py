import math
import os
import signal
import subprocess
from dataclasses import dataclass

DENY_MARKERS = (
    "permission denied",
    "operation not permitted",
    "must be root",
    "need to be root",
    "you need to be root",
    "access denied",
    "insufficient privileges",
    "not privileged",
    "a password is required",
    "not seeing messages from other users",
)


@dataclass
class CommandResult:
    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False

    def blob(self) -> str:
        return f"{self.stdout}\n{self.stderr}"


def access_denied(result: CommandResult) -> bool:
    if result.not_found or result.timed_out:
        return False
    low = result.blob().lower()
    return any(marker in low for marker in DENY_MARKERS)


def _check_timeout(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout must be positive")
    if not math.isfinite(value) or value <= 0:
        raise ValueError("timeout must be positive")
    return value


def _kill_group(proc: subprocess.Popen) -> None:
    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _stream_text(chunks: list[bytes] | None, stream, fallback) -> str:
    if chunks is None:
        return _text(fallback)
    data = b"".join(chunks)
    encoding = getattr(stream, "encoding", None) or "utf-8"
    errors = getattr(stream, "errors", None) or "replace"
    text = data.decode(encoding, errors)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _drain_after_kill(proc: subprocess.Popen, limit: float, exc: subprocess.TimeoutExpired | None = None) -> tuple[str, str]:
    grace = max(min(limit, 1.0), 0.1)
    try:
        out, err = proc.communicate(timeout=grace)
        return _text(out), _text(err)
    except subprocess.TimeoutExpired:
        buffers = getattr(proc, "_fileobj2output", None) or {}
        out = _stream_text(
            buffers.get(proc.stdout) if proc.stdout is not None else None,
            proc.stdout,
            exc.output if exc is not None else "",
        )
        err = _stream_text(
            buffers.get(proc.stderr) if proc.stderr is not None else None,
            proc.stderr,
            exc.stderr if exc is not None else "",
        )
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
        return out, err


class Runner:
    def __init__(self, timeout: float = 5.0):
        self.timeout = _check_timeout(timeout)

    def run(self, argv: list[str], timeout: float | None = None) -> CommandResult:
        if not argv or not all(isinstance(part, str) for part in argv):
            raise ValueError("argv must be a non-empty list of strings")
        if any("\x00" in part for part in argv):
            raise ValueError("argv contains NUL")
        limit = self.timeout if timeout is None else _check_timeout(timeout)
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        try:
            proc = subprocess.Popen(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                start_new_session=True,
            )
        except FileNotFoundError:
            return CommandResult(tuple(argv), None, "", "", not_found=True)
        except PermissionError:
            return CommandResult(tuple(argv), None, "", "permission denied")
        except OSError as exc:
            return CommandResult(tuple(argv), 126, "", str(exc) or "exec failed")
        try:
            out, err = proc.communicate(timeout=limit)
        except subprocess.TimeoutExpired as exc:
            _kill_group(proc)
            out, err = _drain_after_kill(proc, limit, exc)
            return CommandResult(tuple(argv), None, out, err, timed_out=True)
        except BaseException:
            _kill_group(proc)
            _drain_after_kill(proc, 1.0)
            raise
        return CommandResult(tuple(argv), proc.returncode, _text(out), _text(err))
