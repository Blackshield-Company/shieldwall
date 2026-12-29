import unittest

from shieldwall.collectors.ports import (
    collect_ports,
    decode_proc_ip,
    is_local,
    parse_proc_net,
    parse_ss,
    plate_from_listeners,
    read_ss,
)
from shieldwall.commands import SS_ARGV
from shieldwall.config import Allowlist, allowlist_from_config
from shieldwall.report import collect_report
from tests.fakes import FakeRunner, canned, missing_log

SS_TEXT = """
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=1,fd=4))
tcp   LISTEN 0      511                *:443             *:*    users:(("caddy",pid=9,fd=8))
udp   UNCONN 0      0      0.0.0.0%virbr0:53         0.0.0.0:*    users:(("dnsmasq",pid=2,fd=5))
"""

PROC_TCP = """
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
"""

PROC_TCP6 = """
  sl  local_address                         rem_address                         st tx_queue rx_queue
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000
"""

PROC_UDP = """
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9 2 0000000000000000
   1: 00000000:0045 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 9 2 0000000000000000
"""


class PortParseTests(unittest.TestCase):
    def test_ss_listeners_and_process(self):
        found = parse_ss(SS_TEXT)
        ports = {(item.proto, item.port, item.process) for item in found}
        self.assertIn(("tcp", 22, "sshd"), ports)
        self.assertIn(("tcp", 443, "caddy"), ports)
        self.assertIn(("udp", 53, "dnsmasq"), ports)

    def test_proc_decodes_listen_states(self):
        self.assertEqual(decode_proc_ip("0100007F"), "127.0.0.1")
        self.assertEqual(decode_proc_ip("00000000"), "0.0.0.0")
        self.assertEqual(decode_proc_ip("00000000000000000000000001000000"), "::1")
        tcp = parse_proc_net(PROC_TCP, "tcp")
        self.assertEqual({(item.port, item.bind) for item in tcp}, {(22, "0.0.0.0"), (631, "127.0.0.1")})
        tcp6 = parse_proc_net(PROC_TCP6, "tcp6")
        self.assertEqual(tcp6[0].port, 443)
        self.assertEqual(tcp6[0].bind, "::")
        udp = parse_proc_net(PROC_UDP, "udp")
        self.assertEqual([item.port for item in udp], [53])


    def test_ss_without_netid_and_with_scopes(self):
        found = parse_ss(
            'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=1,fd=3))\n'
            'udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:* users:(("dhclient",pid=1,fd=3))\n'
        )
        self.assertEqual(
            [(item.proto, item.port, item.bind, item.process) for item in found],
            [("tcp", 3306, "0.0.0.0", "mysqld"), ("udp", 546, "fe80::1", "dhclient")],
        )

    def test_ss_says_what_it_could_not_read(self):
        self.assertEqual(read_ss("tcp LISTEN 0 128 0.0.0.0:mysql 0.0.0.0:*").unread, 1)
        self.assertTrue(read_ss("tcp ESTAB 0 0 10.0.0.2:22 198.51.100.4:51000").connections)
        self.assertFalse(read_ss("ss: command not found").recognised)

    def test_connection_states_without_netid_never_report_no_listeners(self):
        header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
        for state in ("CLOSING", "CLOSE", "ESTAB", "TIME-WAIT", "NEW-SYN-RECV"):
            text = f"{header}{state} 0 0 10.0.0.2:12345 198.51.100.4:51000\n"
            table = read_ss(text)
            self.assertTrue(table.connections, state)
            self.assertEqual(table.listeners, [], state)
            plate = collect_ports(
                FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, text)}),
                Allowlist(),
                proc_reader=lambda: {},
            )
            self.assertEqual(plate.status, "unknown", state)

    def test_proc_net_malformed_addresses_skipped(self):
        text = "\n".join(
            [
                "   0: 00000000:0016:extra 00000000:0000 0A 0 0 0 0 0 0",
                "   1: 0100007F:0277:00 00000000:0000 0A 0 0 0 0 0 0",
                "   2: 00000000:10000 00000000:0000 0A 0 0 0 0 0 0",
                "   3: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0",
            ]
        )
        listeners = parse_proc_net(text, "tcp")
        self.assertEqual([(item.port, item.bind) for item in listeners], [(22, "0.0.0.0")])

    def test_split_addr_rejects_out_of_range_port(self):
        table = read_ss("tcp LISTEN 0 128 0.0.0.0:99999 0.0.0.0:*\n")
        self.assertEqual(table.unread, 1)
        self.assertEqual(table.listeners, [])

    def test_local_addresses(self):
        for host in (
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "0:0:0:0:0:0:0:1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "localhost",
            "LOCALHOST",
        ):
            self.assertTrue(is_local(host), host)
        for host in ("0.0.0.0", "*", "::", "172.17.0.1", "fe80::1", "127.1"):
            self.assertFalse(is_local(host), host)

    def test_proc_garbage_is_unknown_not_an_empty_pass(self):
        for text in (
            "garbage output that is not proc\n",
            "sl local_address rem_address st\n0: ZZZZZZZZ:0016 00000000:0000 0A\n",
            "0: 00000000:10000 00000000:0000 0A\n",
            "0: 00000000:0016 00000000:0000 ZZ\n",
            "malformed row without columns\n",
        ):
            with self.subTest(text=text):
                plate = collect_ports(
                    FakeRunner({}),
                    Allowlist(configured=True),
                    proc_reader=lambda: {"tcp": text},
                )
                self.assertEqual(plate.status, "unknown")
                self.assertIsNotNone(plate.error)

    def test_proc_valid_header_and_non_listen_states_have_no_unread(self):
        header = "  sl  local_address rem_address   st tx_queue rx_queue\n"
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        empty = collect_ports(
            FakeRunner({}),
            allow,
            proc_reader=lambda: {"tcp": header},
        )
        self.assertEqual(empty.status, "intact")
        full = collect_ports(
            FakeRunner({}),
            allow,
            proc_reader=lambda: {"tcp": PROC_TCP},
        )
        self.assertNotEqual(full.status, "unknown")


class PortAllowlistTests(unittest.TestCase):
    def test_unexpected_port_is_broken(self):
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        plate = plate_from_listeners(parse_ss(SS_TEXT), allow, "ss")
        self.assertEqual(plate.status, "broken")
        blob = "\n".join(plate.evidence)
        self.assertIn(":443", blob)
        self.assertIn("not in allowlist", blob)
        self.assertIn(":22", blob)
        self.assertIn("allow", blob)

    def test_allowed_ports_are_intact(self):
        allow = allowlist_from_config(
            {"ports": {"allow": [22, 443], "proto": {"udp": [53]}}}
        )
        plate = plate_from_listeners(parse_ss(SS_TEXT), allow, "ss")
        self.assertEqual(plate.status, "intact")

    def test_local_listener_is_shown_but_not_flagged(self):
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        local = "tcp LISTEN 0 244 127.0.0.1:5432 0.0.0.0:*\n"
        plate = plate_from_listeners(parse_ss(local), allow, "ss")
        self.assertEqual((plate.status, plate.detail), ("intact", "local only"))
        self.assertIn("this machine only", plate.evidence[0])
        both = parse_ss(local + "tcp LISTEN 0 244 [::]:5432 [::]:*\n")
        plate = plate_from_listeners(both, allow, "ss")
        self.assertEqual(plate.status, "broken")
        self.assertIn("tcp :5432 :: - not in allowlist", plate.evidence[0])

    def test_unreadable_ss_is_unknown_not_intact(self):
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        for text in (
            "ss: command not found",
            "tcp LISTEN 0 128 0.0.0.0:mysql 0.0.0.0:*",
            "tcp ESTAB 0 0 10.0.0.2:22 198.51.100.4:51000",
            "tcp        0      0 0.0.0.0:3306   0.0.0.0:*    LISTEN   812/mysqld",
        ):
            runner = FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, text)})
            plate = collect_ports(runner, allow, proc_reader=lambda: {})
            self.assertEqual(plate.status, "unknown", text)
            self.assertIsNotNone(plate.error)

    def test_unreadable_allowlist_is_unknown(self):
        runner = FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, SS_TEXT)})
        for item in ("8000-8010", "22/sctp", 70000, {"proto": "tcp"}):
            report = collect_report(
                {"ports": {"allow": [item]}, "secrets": {"path": "/tmp/shieldwall-missing-scan-path"}},
                runner,
                log_reader=missing_log,
                which=lambda _name: None,
            )
            plate = report.plates[1]
            self.assertEqual(plate.status, "unknown", item)
            self.assertIn("allowlist", plate.error)

    def test_proto_specific_allowlist(self):
        allow = allowlist_from_config({"ports": {"allow": ["22/tcp"], "proto": {"udp": [53]}}})
        self.assertTrue(allow.allows("tcp", 22))
        self.assertFalse(allow.allows("udp", 22))
        self.assertTrue(allow.allows("udp", 53))
        self.assertFalse(allow.allows("tcp", 53))

    def test_empty_allowlist_flags_listeners(self):
        plate = plate_from_listeners(parse_ss(SS_TEXT), Allowlist(), "ss")
        self.assertEqual(plate.status, "broken")
        self.assertIn("no allowlist configured", plate.evidence[0])

    def test_no_listeners_intact(self):
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        plate = plate_from_listeners([], allow, "ss")
        self.assertEqual(plate.status, "intact")

    def test_ss_command_uses_allowlist(self):
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        runner = FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, SS_TEXT)})
        plate = collect_ports(runner, allow, proc_reader=lambda: {})
        self.assertEqual(plate.status, "broken")
        self.assertEqual(runner.calls, [tuple(SS_ARGV)])

    def test_proc_fallback_when_ss_missing(self):
        allow = allowlist_from_config({"ports": {"allow": [22, 443], "proto": {"udp": [53]}}})
        runner = FakeRunner({})
        plate = collect_ports(
            runner,
            allow,
            proc_reader=lambda: {"tcp": PROC_TCP, "tcp6": PROC_TCP6, "udp": PROC_UDP, "udp6": ""},
        )
        self.assertEqual(plate.status, "intact")
        self.assertIn("source: proc", plate.evidence)
        self.assertIn("tcp :631 127.0.0.1 - this machine only", plate.evidence)

    def test_missing_ss_and_proc_is_unknown(self):
        plate = collect_ports(FakeRunner({}), Allowlist(configured=True), proc_reader=lambda: {})
        self.assertEqual(plate.status, "unknown")
        self.assertNotEqual(plate.status, "intact")
        self.assertIsNotNone(plate.error)

    def test_ss_permission_falls_back_then_unknown(self):
        runner = FakeRunner(
            {tuple(SS_ARGV): canned(SS_ARGV, stderr="permission denied", returncode=1)}
        )
        plate = collect_ports(runner, Allowlist(), proc_reader=lambda: {})
        self.assertEqual(plate.status, "unknown")
