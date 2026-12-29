import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

_PORT_DIGITS = re.compile(r"[0-9]+")
_SIGNED_DIGITS = re.compile(r"[+-]?[0-9]+")


def default_config_path() -> Path:
    return Path.home() / ".config" / "shieldwall" / "config.toml"


def load_config(path: str | None = None) -> dict:
    if path is None:
        candidate = default_config_path()
        if not candidate.is_file():
            return {}
        target = candidate
    else:
        target = Path(path)
        if not target.is_file():
            raise FileNotFoundError(f"config not found: {path}")
    with target.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError("config must be a TOML table")
    return data


def _section(cfg: dict, name: str) -> dict:
    if not isinstance(cfg, dict):
        raise ValueError("config must be a table")
    section = cfg.get(name)
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise ValueError(f"[{name}] must be a table")
    return section


def _int_value(value: object, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _SIGNED_DIGITS.fullmatch(value.strip()):
        return int(value.strip())
    raise ValueError(f"{name} must be an integer")


@dataclass
class Allowlist:
    any_proto: set[int] = field(default_factory=set)
    by_proto: dict[str, set[int]] = field(default_factory=dict)
    configured: bool = False

    def allows(self, proto: str, port: int) -> bool:
        if port in self.any_proto:
            return True
        return port in self.by_proto.get(proto, set())


def _port_number(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError(f"not a port number: {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _PORT_DIGITS.fullmatch(value.strip()):
        return int(value.strip())
    raise ValueError(f"not a port number: {value!r}")


def _add_port(allowlist: Allowlist, port: int, proto: str | None) -> None:
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    if proto is not None:
        norm = proto.strip().lower() if isinstance(proto, str) else ""
        if norm not in ("tcp", "udp"):
            raise ValueError(f"unknown protocol: {proto}")
        allowlist.by_proto.setdefault(norm, set()).add(port)
    else:
        allowlist.any_proto.add(port)


def _parse_allow_item(allowlist: Allowlist, item: object) -> None:
    if isinstance(item, bool):
        raise ValueError(f"unsupported allowlist entry: {item!r}")
    if isinstance(item, int):
        _add_port(allowlist, item, None)
        return
    if isinstance(item, str):
        text = item.strip()
        if "/" in text:
            port_s, proto = text.split("/", 1)
            _add_port(allowlist, _port_number(port_s), proto.strip().lower())
        else:
            _add_port(allowlist, _port_number(text), None)
        return
    if isinstance(item, dict):
        port = _port_number(item.get("port"))
        proto = item.get("proto")
        _add_port(allowlist, port, str(proto).strip().lower() if proto is not None else None)
        return
    raise ValueError(f"unsupported allowlist entry: {item!r}")


def allowlist_from_config(cfg: dict) -> Allowlist:
    ports = _section(cfg, "ports")
    allowlist = Allowlist()
    items = ports.get("allow")
    if items is None:
        items = []
    if not isinstance(items, (list, tuple)):
        raise ValueError("ports allow must be a list")
    proto_map = ports.get("proto")
    if proto_map is None:
        proto_map = {}
    if not isinstance(proto_map, dict):
        raise ValueError("ports proto must be a table")
    if items or proto_map:
        allowlist.configured = True
    for item in items:
        _parse_allow_item(allowlist, item)
    for proto, values in proto_map.items():
        if not isinstance(values, (list, tuple)):
            raise ValueError(f"ports for protocol {proto!r} must be a list")
        for value in values:
            _add_port(allowlist, _port_number(value), str(proto))
    return allowlist


def ssh_settings(cfg: dict) -> tuple[int, int]:
    section = _section(cfg, "ssh")
    last_n = _int_value(section.get("last_n", 20), "ssh last_n")
    fail_broken = _int_value(section.get("fail_broken", 10), "ssh fail_broken")
    if last_n < 1:
        last_n = 1
    if fail_broken < 1:
        fail_broken = 1
    return last_n, fail_broken


def secrets_path(cfg: dict) -> str:
    section = _section(cfg, "secrets")
    path = section.get("path")
    if path is None or path == "":
        return "."
    if not isinstance(path, str):
        raise ValueError("secrets path must be a string")
    return path


def serve_settings(cfg: dict) -> tuple[str, int]:
    section = _section(cfg, "serve")
    host = section.get("host", "127.0.0.1")
    if not isinstance(host, str):
        raise ValueError("serve host must be a string")
    port = _int_value(section.get("port", 8787), "serve port")
    return host, port
