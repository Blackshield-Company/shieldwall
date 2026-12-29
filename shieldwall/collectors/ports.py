import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from shieldwall.commands import SS_ARGV
from shieldwall.config import Allowlist
from shieldwall.model import Plate, unknown_plate
from shieldwall.runner import access_denied

PROC_PATHS = {
    "tcp": "/proc/net/tcp",
    "tcp6": "/proc/net/tcp6",
    "udp": "/proc/net/udp",
    "udp6": "/proc/net/udp6",
}

_PROCESS = re.compile(r'\(\("([^"]+)"')
_ADDRESS = re.compile(r"(?:\[([^\]]*)\]|([^\[\]%]*))(?:%[^:\]]+)?:(\d+)")
_HEADER = re.compile(r"Netid\s+State|State\s+Recv-Q", re.IGNORECASE)
_CONNECTION_STATES = {
    "CLOSE",
    "CLOSE-WAIT",
    "CLOSING",
    "ESTAB",
    "FIN-WAIT-1",
    "FIN-WAIT-2",
    "LAST-ACK",
    "NEW-SYN-RECV",
    "NEW_SYN_RECV",
    "SYN-RECV",
    "SYN-SENT",
    "TIME-WAIT",
}


@dataclass
class Listener:
    proto: str
    port: int
    bind: str
    process: str = ""


@dataclass
class SocketTable:
    """What the ss output held, and what in it could not be read."""

    listeners: list[Listener] = field(default_factory=list)
    unread: int = 0
    recognised: bool = False
    connections: bool = False


def split_addr(local: str) -> tuple[str, int]:
    match = _ADDRESS.fullmatch(local)
    if not match:
        raise ValueError(f"bad address: {local}")
    port = int(match.group(3))
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    host = match.group(1) if match.group(1) is not None else match.group(2)
    return host.split("%", 1)[0], port


def is_local(host: str) -> bool:
    """True for an address that only this machine can reach."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.lower() == "localhost"
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


def read_ss(text: str) -> SocketTable:
    table = SocketTable()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _HEADER.match(line):
            table.recognised = True
            continue
        parts = line.split()
        if parts[0] in ("LISTEN", "UNCONN"):  # ss leaves out Netid when asked for one protocol
            parts.insert(0, "tcp" if parts[0] == "LISTEN" else "udp")
        if parts[0] in _CONNECTION_STATES:
            table.connections = True
            continue
        proto = parts[0].lower()[:3]
        if proto not in ("tcp", "udp") or len(parts) < 2 or parts[1].isdigit():
            continue  # a number in second place is netstat's layout
        table.recognised = True
        if parts[1] != ("LISTEN" if proto == "tcp" else "UNCONN"):
            table.connections = True
            continue
        try:
            host, port = split_addr(parts[4] if len(parts) > 4 else "")
        except ValueError:
            table.unread += 1
            continue
        match = _PROCESS.search(line)
        process = match.group(1) if match else ""
        table.listeners.append(Listener(proto=proto, port=port, bind=host, process=process))
    return table


def parse_ss(text: str) -> list[Listener]:
    return read_ss(text).listeners


def decode_proc_ip(hexip: str) -> str:
    if len(hexip) == 8:
        raw = bytes.fromhex(hexip)[::-1]
        return ".".join(str(byte) for byte in raw)
    if len(hexip) == 32:
        chunks = []
        for index in range(0, 32, 8):
            chunks.append(bytes.fromhex(hexip[index : index + 8])[::-1])
        return str(ipaddress.IPv6Address(b"".join(chunks)))
    raise ValueError(f"bad proc address: {hexip}")


def _read_proc_net(text: str, kind: str) -> tuple[list[Listener], int]:
    base = "tcp" if kind.startswith("tcp") else "udp"
    want_state = 0x0A if base == "tcp" else 0x07
    found: list[Listener] = []
    unread = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] == "sl":
            continue  # column header
        if len(parts) < 4 or ":" not in parts[1] or not re.fullmatch(r"[0-9A-Fa-f]{2}", parts[3]):
            unread += 1
            continue
        if int(parts[3], 16) != want_state:
            continue
        try:
            ip_hex, port_hex = parts[1].split(":")
            if not re.fullmatch(r"[0-9A-Fa-f]{1,4}", port_hex):
                raise ValueError(f"bad proc port: {port_hex}")
            host = decode_proc_ip(ip_hex)
            port = int(port_hex, 16)
        except ValueError:
            unread += 1
            continue
        found.append(Listener(proto=base, port=port, bind=host, process=""))
    return found, unread


def parse_proc_net(text: str, kind: str) -> list[Listener]:
    return _read_proc_net(text, kind)[0]


def read_proc_files() -> dict[str, str | None]:
    found = False
    out: dict[str, str | None] = {}
    for name, path in PROC_PATHS.items():
        try:
            out[name] = Path(path).read_text(encoding="utf-8", errors="replace")
            found = True
        except OSError:
            out[name] = None
    if not found:
        return {}
    return out


def dedupe_listeners(listeners: list[Listener]) -> list[Listener]:
    order: list[tuple[str, int, bool]] = []
    by_key: dict[tuple[str, int, bool], Listener] = {}
    for item in listeners:
        key = (item.proto, item.port, is_local(item.bind))
        if key not in by_key:
            by_key[key] = item
            order.append(key)
        elif not by_key[key].process and item.process:
            by_key[key] = item
    return [by_key[key] for key in order]


def plate_from_listeners(
    listeners: list[Listener], allowlist: Allowlist, source: str, unread: int = 0
) -> Plate:
    unique = dedupe_listeners(listeners)
    local = [item for item in unique if is_local(item.bind)]
    exposed = [item for item in unique if not is_local(item.bind)]
    unexpected = [item for item in exposed if not allowlist.allows(item.proto, item.port)]
    allowed = [item for item in exposed if allowlist.allows(item.proto, item.port)]
    error = None
    if unexpected:
        status = "broken"
        detail = f":{unexpected[0].port} ?"
    elif unread:
        status = "unknown"
        detail = "unreadable"
        error = f"unreadable lines in {source} output: {unread}"
    elif exposed:
        status = "intact"
        proc = exposed[0].process or "ok"
        detail = f":{exposed[0].port} {proc}"
    elif local:
        status = "intact"
        detail = "local only"
    else:
        status = "intact"
        detail = "none"
    evidence: list[str] = []
    if not allowlist.configured and exposed:
        evidence.append("no allowlist configured; every open port is unexpected")
    for group, flag in ((unexpected, "not in allowlist"), (allowed, "allow"), (local, "this machine only")):
        for item in group:
            proc = item.process or "-"
            evidence.append(f"{item.proto} :{item.port} {item.bind} {proc} {flag}")
    if unread:
        evidence.append(f"unreadable lines: {unread}")
    if not unique:
        evidence.append(f"no listening sockets ({source})")
    evidence.append(f"source: {source}")
    return Plate(
        name="ports",
        status=status,
        headline=f"{len(unique)} listen",
        detail=detail,
        evidence=evidence,
        error=error,
    )


def collect_ports(runner, allowlist: Allowlist | None = None, proc_reader=None) -> Plate:
    allowlist = allowlist if allowlist is not None else Allowlist()
    ss = runner.run(SS_ARGV)
    ss_error = None
    if ss.not_found:
        ss_error = "ss not found"
    elif ss.timed_out:
        ss_error = "ss timed out"
    elif access_denied(ss) and not (ss.stdout or "").strip():
        ss_error = "ss: permission denied"
    elif ss.returncode == 0:
        table = read_ss(ss.stdout)
        if table.listeners or table.unread:
            return plate_from_listeners(table.listeners, allowlist, "ss", table.unread)
        if not ss.stdout.strip() or (table.recognised and not table.connections):
            return plate_from_listeners([], allowlist, "ss")
        ss_error = "ss output not recognised"
    elif ss.returncode is not None:
        ss_error = f"ss exited {ss.returncode}"
    else:
        ss_error = "ss failed"

    reader = proc_reader or read_proc_files
    try:
        files = reader()
    except OSError as exc:
        return unknown_plate("ports", ss_error or str(exc), "no sockets")
    if not files:
        return unknown_plate("ports", ss_error or "ss missing and /proc/net unreadable", "no sockets")
    listeners: list[Listener] = []
    any_text = False
    unread = 0
    for name, text in files.items():
        if not text:
            continue
        any_text = True
        rows, bad = _read_proc_net(text, name)
        listeners.extend(rows)
        unread += bad
    if not any_text:
        return unknown_plate("ports", ss_error or "/proc/net unreadable", "no sockets")
    return plate_from_listeners(listeners, allowlist, "proc", unread)
