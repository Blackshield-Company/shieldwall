import unittest

from shieldwall.collectors.firewall import (
    collect_firewall,
    nft_input_chains,
    parse_firewalld_state,
    parse_firewalld_target,
    parse_nft_ruleset,
    parse_ufw_default,
    parse_ufw_status,
)
from shieldwall.commands import (
    FIREWALLD_LIST_ARGV,
    FIREWALLD_STATE_ARGV,
    NFT_ARGV,
    UFW_STATUS_ARGV,
    UFW_VERBOSE_ARGV,
)
from tests.fakes import FakeRunner, canned

NFT_FIREWALLD_REJECT = """
table inet firewalld {
    chain filter_INPUT {
        type filter hook input priority filter + 10; policy accept;
        reject with icmpx admin-prohibited
    }
}
"""

NFT_V6_DROP = """
table ip6 filter {
    chain INPUT {
        type filter hook input priority filter; policy drop;
    }
}
"""

NFT_DEFAULT_FAMILY = """
table filter {
    chain input {
        type filter hook input priority 0; policy drop;
    }
}
"""


class FirewallParserEdgeTests(unittest.TestCase):
    def test_nft_input_chain_details_and_families(self):
        chains = nft_input_chains(NFT_V6_DROP + NFT_DEFAULT_FAMILY)
        self.assertEqual(
            [(c.family, c.table, c.name, c.verdict) for c in chains],
            [("ip6", "filter", "INPUT", "drop"), ("ip", "filter", "input", "drop")],
        )
        info = parse_nft_ruleset(NFT_V6_DROP)
        self.assertEqual((info["status"], info["policy"]), ("scored", "v6 only"))
        self.assertEqual(info["chains"], ["ip6 INPUT: drop"])

        both = parse_nft_ruleset(
            'table ip f { chain i { type filter hook input priority 0; reject; } }\n' + NFT_V6_DROP
        )
        self.assertEqual((both["status"], both["policy"]), ("intact", "reject"))

    def test_default_family_drop_and_non_hook_chains_ignored(self):
        info = parse_nft_ruleset(NFT_DEFAULT_FAMILY)
        self.assertEqual((info["status"], info["policy"]), ("scored", "v4 only"))
        regular_only = "table inet t { chain r { policy drop; } }"
        self.assertIsNone(parse_nft_ruleset(regular_only))
        self.assertEqual(nft_input_chains(regular_only), [])

    def test_brace_characters_in_hash_comments_do_not_close_blocks(self):
        text = (
            "table inet filter {\n"
            "    # } } chain fake {\n"
            "    chain input {\n"
            "        type filter hook input priority filter; policy drop;\n"
            "    } # { unbalanced\n"
            "}\n"
        )
        info = parse_nft_ruleset(text)
        self.assertEqual((info["status"], info["policy"]), ("intact", "drop"))
        self.assertEqual(info["chains"], ["inet input: drop"])

    def test_firewalld_ufw_parse_edge_cases(self):
        self.assertEqual(parse_firewalld_state("RUNNING\n"), "running")
        self.assertEqual(parse_firewalld_state("FirewallD is not running"), "stopped")
        self.assertIsNone(parse_firewalld_state("unknown state"))
        self.assertIsNone(parse_firewalld_target("target:\n"))
        self.assertIsNone(parse_firewalld_target("zone: public\n"))
        self.assertIs(parse_ufw_status("status: ACTIVE"), True)
        self.assertIsNone(parse_ufw_status("active"))
        self.assertEqual(parse_ufw_default("default: REJECT (incoming)"), "reject")
        self.assertIsNone(parse_ufw_default("Default: (incoming)"))


class FirewallCollectEdgeTests(unittest.TestCase):
    def test_nft_reject_plate_detail_and_firewalld_override_of_nft(self):
        reject = "table inet f { chain i { type filter hook input priority 0; policy drop; reject with icmpx admin-prohibited } }"
        plate = collect_firewall(FakeRunner({tuple(NFT_ARGV): canned(NFT_ARGV, reject)}))
        self.assertEqual((plate.status, plate.detail), ("intact", "reject in"))
        self.assertIn("chains: inet i: reject", plate.evidence)

        runner = FakeRunner(
            {
                tuple(NFT_ARGV): canned(NFT_ARGV, NFT_FIREWALLD_REJECT),
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, "target: ACCEPT\n"),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual((plate.status, plate.detail), ("scored", "accept in"))

    def test_firewalld_zone_target_variants_and_listing_failure_with_nft_rules(self):
        reject_pct = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, "target: REJECT%\n"),
            }
        )
        plate = collect_firewall(reject_pct)
        self.assertEqual((plate.status, plate.detail), ("intact", "reject in"))

        custom = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, "target: custom%\n"),
            }
        )
        plate = collect_firewall(custom)
        self.assertEqual(plate.status, "unknown")
        self.assertEqual(plate.error, "firewalld running, target custom")

        failed_listing = FakeRunner(
            {
                tuple(NFT_ARGV): canned(NFT_ARGV, NFT_FIREWALLD_REJECT),
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, "err", returncode=1),
            }
        )
        self.assertEqual(collect_firewall(failed_listing).status, "unknown")
        stopped = FakeRunner(
            {
                tuple(NFT_ARGV): canned(NFT_ARGV, NFT_FIREWALLD_REJECT),
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "not running", returncode=252),
            }
        )
        self.assertEqual(collect_firewall(stopped).status, "intact")

    def test_ufw_verbose_precedence_for_successful_and_empty_outputs(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\nDefault: allow (incoming)\n"),
                tuple(UFW_VERBOSE_ARGV): canned(UFW_VERBOSE_ARGV, "Status: active\nDefault: drop (incoming)\n"),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual((plate.status, plate.detail), ("intact", "drop in"))

        fallback = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\nDefault: deny (incoming)\n"),
                tuple(UFW_VERBOSE_ARGV): canned(UFW_VERBOSE_ARGV, "", returncode=1),
            }
        )
        self.assertEqual(collect_firewall(fallback).status, "intact")

        timed = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\n"),
                tuple(UFW_VERBOSE_ARGV): canned(UFW_VERBOSE_ARGV, "", timed_out=True),
            }
        )
        self.assertEqual(collect_firewall(timed).status, "unknown")

    def test_ufw_failed_verbose_is_unknown_without_a_status_default(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\n"),
                tuple(UFW_VERBOSE_ARGV): canned(
                    UFW_VERBOSE_ARGV,
                    "Status: active\nDefault: deny (incoming)\n",
                    returncode=1,
                ),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual((plate.status, plate.detail), ("unknown", "policy unknown"))
        self.assertEqual(plate.error, "ufw active, default policy not read")

    def test_ufw_failed_verbose_keeps_definite_status_default(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(
                    UFW_STATUS_ARGV, "Status: active\nDefault: deny (incoming)\n"
                ),
                tuple(UFW_VERBOSE_ARGV): canned(
                    UFW_VERBOSE_ARGV,
                    "Status: active\nDefault: allow (incoming)\n",
                    returncode=1,
                ),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual((plate.status, plate.detail), ("intact", "deny in"))

    def test_tool_errors_and_unreadable_outputs_report_unknown_reasons(self):
        cases = [
            ({tuple(NFT_ARGV): canned(NFT_ARGV, timed_out=True)}, "nft timed out"),
            ({tuple(NFT_ARGV): canned(NFT_ARGV, returncode=2)}, "nft exited 2"),
            ({tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, timed_out=True)}, "firewall-cmd timed out"),
            ({tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "maybe")}, "firewall-cmd state unreadable"),
            ({tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, timed_out=True)}, "ufw timed out"),
            ({tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "garbage")}, "ufw status unreadable"),
        ]
        for mapping, error in cases:
            with self.subTest(error=error):
                plate = collect_firewall(FakeRunner(mapping))
                self.assertEqual(plate.status, "unknown")
                self.assertEqual(plate.error, error)
                self.assertEqual(plate.detail, "unreadable")
