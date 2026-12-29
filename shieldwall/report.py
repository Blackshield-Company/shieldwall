import socket

from shieldwall.collectors.firewall import collect_firewall
from shieldwall.collectors.ports import collect_ports
from shieldwall.collectors.secrets import collect_secrets
from shieldwall.collectors.ssh import collect_ssh
from shieldwall.collectors.updates import collect_updates
from shieldwall.config import allowlist_from_config, secrets_path, ssh_settings
from shieldwall.meter import armor_meter
from shieldwall.model import Plate, Report, unknown_plate


def _ports_plate(runner, config: dict, proc_reader) -> Plate:
    try:
        allowlist = allowlist_from_config(config)
    except (TypeError, ValueError) as exc:
        return unknown_plate("ports", f"allowlist not readable: {exc}", "bad allowlist")
    return collect_ports(runner, allowlist, proc_reader=proc_reader)


def _ssh_plate(runner, config: dict, log_reader) -> Plate:
    try:
        last_n, fail_broken = ssh_settings(config)
    except (TypeError, ValueError) as exc:
        return unknown_plate("ssh", f"ssh settings not readable: {exc}", "bad config")
    return collect_ssh(runner, last_n=last_n, fail_broken=fail_broken, log_reader=log_reader)


def _secrets_plate(runner, config: dict, which) -> Plate:
    try:
        path = secrets_path(config)
    except (TypeError, ValueError) as exc:
        return unknown_plate("secrets", f"secrets settings not readable: {exc}", "bad config")
    return collect_secrets(runner, path, which=which)


def collect_report(
    config: dict | None = None,
    runner=None,
    proc_reader=None,
    log_reader=None,
    which=None,
    host: str | None = None,
) -> Report:
    config = config if isinstance(config, dict) else {}
    if runner is None:
        from shieldwall.runner import Runner

        runner = Runner()
    plates = [
        collect_firewall(runner),
        _ports_plate(runner, config, proc_reader),
        _ssh_plate(runner, config, log_reader),
        collect_updates(runner),
        _secrets_plate(runner, config, which),
    ]
    meter = armor_meter([plate.status for plate in plates])
    name = host or socket.gethostname() or "local"
    return Report(host=name, plates=plates, meter=meter)
