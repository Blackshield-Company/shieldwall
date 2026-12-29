import re

from shieldwall.commands import APT_ARGV, CHECKUPDATES_ARGV, DNF_ARGV
from shieldwall.model import Plate, unknown_plate
from shieldwall.runner import access_denied

_RPM_NAME = re.compile(r"\S+\.(?:x86_64|aarch64|noarch|i[3-6]86|armv7hl|ppc64le|s390x)(?!\S)")
_PACMAN_UPDATE = re.compile(r"^(\S+)\s+\S+\s+->\s+\S+")


def parse_apt_upgradable(text: str) -> list[str]:
    names: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Listing", "WARNING", "E:", "W:", "N:")):
            continue
        token = line.split()[0]
        if "/" not in token:
            continue
        names.append(token.split("/")[0])
    return names


def _looks_like_apt_list(text: str) -> bool:
    return any(line.strip().startswith("Listing") for line in text.splitlines())


def parse_dnf_check_update(text: str, returncode: int | None) -> list[str] | None:
    if returncode == 0:
        return []
    if returncode != 100:
        return None
    names: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.lower().startswith("obsoleting"):
            break  # what follows only repeats packages
        # A long name can stand on a line of its own, with the version on the next.
        match = _RPM_NAME.match(line)
        if match:
            names.append(match.group())
    return names or None  # 100 means updates are waiting, so an empty list was misread


def parse_checkupdates(text: str, returncode: int | None) -> list[str] | None:
    if returncode == 2:
        return []
    if returncode != 0:
        return None
    names: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("::"):
            continue
        match = _PACMAN_UPDATE.match(line)
        if match:
            names.append(match.group(1))
    return names or None


def updates_plate(backend: str, names: list[str]) -> Plate:
    count = len(names)
    evidence = [f"{count} pending via {backend}"]
    evidence.extend(names[:8])
    if count > 8:
        evidence.append(f"{count - 8} more")
    return Plate(
        name="updates",
        status="intact" if count == 0 else "scored",
        headline=f"{count} pending",
        detail=backend,
        evidence=evidence,
    )


def collect_updates(runner) -> Plate:
    apt = runner.run(APT_ARGV)
    if not apt.not_found:
        if apt.timed_out:
            return unknown_plate("updates", "apt timed out", "apt")
        if access_denied(apt):
            return unknown_plate("updates", "apt: permission denied", "apt")
        if apt.returncode != 0:
            return unknown_plate("updates", f"apt exited {apt.returncode}", "apt")
        names = parse_apt_upgradable(apt.stdout)
        if not names and not _looks_like_apt_list(apt.stdout):
            return unknown_plate("updates", "apt output not recognised", "apt")
        return updates_plate("apt", names)

    dnf = runner.run(DNF_ARGV)
    if not dnf.not_found:
        if dnf.timed_out:
            return unknown_plate("updates", "dnf timed out", "dnf")
        if access_denied(dnf):
            return unknown_plate("updates", "dnf: permission denied", "dnf")
        names = parse_dnf_check_update(dnf.stdout, dnf.returncode)
        if names is None:
            return unknown_plate("updates", f"dnf exited {dnf.returncode}", "dnf")
        return updates_plate("dnf", names)

    pac = runner.run(CHECKUPDATES_ARGV)
    if not pac.not_found:
        if pac.timed_out:
            return unknown_plate("updates", "checkupdates timed out", "pacman")
        if access_denied(pac):
            return unknown_plate("updates", "checkupdates: permission denied", "pacman")
        names = parse_checkupdates(pac.stdout, pac.returncode)
        if names is None:
            return unknown_plate("updates", f"checkupdates exited {pac.returncode}", "pacman")
        return updates_plate("pacman", names)

    return unknown_plate("updates", "no package manager check command found", "no tool")
