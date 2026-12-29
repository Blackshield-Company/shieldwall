import unittest
from unittest.mock import patch

from shieldwall.collectors.ports import (
    PROC_PATHS,
    Listener,
    collect_ports,
    decode_proc_ip,
    dedupe_listeners,
    plate_from_listeners,
    read_proc_files,
    read_ss,
    split_addr,
)
from shieldwall.commands import SS_ARGV
from shieldwall.config import Allowlist, allowlist_from_config
from tests.fakes import FakeRunner, canned

HEADER = "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"


class PortParserEdgeTests(unittest.TestCase):
    def test_split_addr_boundaries_and_scopes(self):
        self.assertEqual(split_addr("0.0.0.0:0"), ("0.0.0.0", 0))
        self.assertEqual(split_addr("[::1]:65535"), ("::1", 65535))
        self.assertEqual(split_addr("[fe80::1%eth0]:546"), ("fe80::1", 546))
        self.assertEqual(split_addr("*:8080"), ("*", 8080))
        for bad in ("", "127.0.0.1", "127.0.0.1:-1", "127.0.0.1:65536", "[::1]:"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    split_addr(bad)

    def test_decode_proc_ipv6_and_invalid_hex(self):
        self.assertEqual(decode_proc_ip("b80d0120" + "0" * 16 + "01000000"), "2001:db8::1")
        for bad in ("0011", "GGGGGGGG", "0" * 16):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    decode_proc_ip(bad)

    def test_read_ss_normalizes_protocols_and_counts_short_rows_unread(self):
        table = read_ss(
            "tcp6 LISTEN 0 128 [::1]:631 [::]:*\n"
            "udp6 UNCONN 0 0 [::]:546 [::]:*\n"
            "tcp LISTEN 0\n"
        )
        self.assertTrue(table.recognised)
        self.assertEqual(
            [(l.proto, l.port) for l in table.listeners],
            [("tcp", 631), ("udp", 546)],
        )
        self.assertEqual(table.unread, 1)


class ListenerPlateEdgeTests(unittest.TestCase):
    def test_dedupe_keys_and_process_preference(self):
        items = [
            Listener("tcp", 8080, "0.0.0.0", ""),
            Listener("tcp", 8080, "192.0.2.5", "nginx"),
            Listener("tcp", 8080, "127.0.0.1", "local-one"),
            Listener("tcp", 8080, "::1", "local-two"),
            Listener("udp", 8080, "0.0.0.0", "dns"),
        ]
        unique = dedupe_listeners(items)
        self.assertEqual(len(unique), 3)
        self.assertEqual((unique[0].process, unique[0].bind), ("nginx", "192.0.2.5"))
        self.assertEqual((unique[1].bind, unique[1].process), ("127.0.0.1", "local-one"))
        self.assertEqual(unique[2].proto, "udp")

    def test_plate_unexpected_beats_unread_and_allowed_detail(self):
        exposed = Listener("tcp", 9999, "0.0.0.0", "svc")
        plate = plate_from_listeners([exposed], Allowlist(configured=True), "ss", unread=2)
        self.assertEqual(plate.status, "broken")
        self.assertIsNone(plate.error)
        self.assertIn("unreadable lines: 2", plate.evidence)
        self.assertEqual(plate.headline, "1 listen")

        allow = allowlist_from_config({"ports": {"allow": [443]}})
        allowed = plate_from_listeners([Listener("tcp", 443, "*", "nginx")], allow, "ss")
        self.assertEqual((allowed.status, allowed.detail, allowed.headline), ("intact", ":443 nginx", "1 listen"))

    def test_collect_ports_ss_partial_unread_does_not_fall_back(self):
        text = HEADER + "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:bad 0.0.0.0:*\n"
        allow = allowlist_from_config({"ports": {"allow": [22]}})
        calls = []

        def proc_reader():
            calls.append(1)
            return {"tcp": "sl local_address rem_address st\n"}

        plate = collect_ports(
            FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, text)}),
            allow,
            proc_reader=proc_reader,
        )
        self.assertEqual(plate.status, "unknown")
        self.assertEqual(plate.error, "unreadable lines in ss output: 1")
        self.assertEqual(calls, [])

    def test_connections_only_ss_falls_back_to_proc_header(self):
        ss_text = HEADER + "tcp ESTAB 0 0 10.0.0.2:22 198.51.100.4:5\n"
        header_only = "sl local_address rem_address st\n"
        plate = collect_ports(
            FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, ss_text)}),
            Allowlist(configured=True),
            proc_reader=lambda: {"tcp": header_only, "udp": ""},
        )
        self.assertEqual(plate.status, "intact")
        self.assertIn("source: proc", plate.evidence)
        self.assertIn("no listening sockets (proc)", plate.evidence)

    def test_proc_reader_oserror_and_empty_files_are_unknown(self):
        def failing_reader():
            raise OSError("proc failed")

        plate = collect_ports(
            FakeRunner({tuple(SS_ARGV): canned(SS_ARGV, timed_out=True)}),
            Allowlist(),
            proc_reader=failing_reader,
        )
        self.assertEqual((plate.status, plate.error, plate.detail), ("unknown", "ss timed out", "no sockets"))

        empty_files = collect_ports(
            FakeRunner({}),
            Allowlist(),
            proc_reader=lambda: {"tcp": None, "udp": "", "tcp6": None, "udp6": ""},
        )
        self.assertEqual(empty_files.status, "unknown")
        self.assertEqual(empty_files.error, "ss not found")

    def test_read_proc_files_partial_and_total_failure(self):
        def partial(self, *args, **kwargs):
            if str(self).endswith("tcp6"):
                raise PermissionError("denied")
            return "ok"

        with patch("pathlib.Path.read_text", new=partial):
            files = read_proc_files()
        self.assertEqual(set(files), set(PROC_PATHS))
        self.assertIsNone(files["tcp6"])
        self.assertEqual(files["udp"], "ok")

        def denied(self, *args, **kwargs):
            raise OSError("no proc")

        with patch("pathlib.Path.read_text", new=denied):
            self.assertEqual(read_proc_files(), {})
