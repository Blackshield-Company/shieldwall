import unittest

from shieldwall.collectors.firewall import (
    collect_firewall,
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

NFT_DROP = """
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
}
"""

NFT_ACCEPT = """
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
}
"""

NFT_FINAL_DROP = """
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		ct state { established, related } accept
		tcp dport 22 accept
		counter packets 5 bytes 9 drop
	}
}
"""

NFT_V4_ONLY = """
table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
}
table ip6 filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
}
"""

NFT_FIREWALLD = """
table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state { established, related } accept
		iifname "lo" accept
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
}
"""

NFT_MIXED = """
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
	}
	chain input_extra {
		type filter hook input priority filter; policy accept;
	}
}
"""

FIREWALLD_DROP = """
public (active)
  target: DROP
  interfaces: eth0
  services: ssh
"""

FIREWALLD_ACCEPT = """
public (active)
  target: ACCEPT
"""

FIREWALLD_DEFAULT = """
public (active)
  target: default
"""

UFW_VERBOSE_DENY = """
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
"""

UFW_VERBOSE_ALLOW = """
Status: active
Default: allow (incoming), allow (outgoing), deny (routed)
"""


class FirewallParseTests(unittest.TestCase):
    def test_nft_drop_ignores_forward_accept(self):
        info = parse_nft_ruleset(NFT_DROP)
        self.assertEqual(info["status"], "intact")
        self.assertEqual(info["policy"], "drop")

    def test_nft_accept_is_scored(self):
        info = parse_nft_ruleset(NFT_ACCEPT)
        self.assertEqual(info["status"], "scored")

    def test_nft_drop_wins_over_a_second_accept_chain(self):
        # fail2ban and others add an accept chain of their own; a drop is still final
        info = parse_nft_ruleset(NFT_MIXED)
        self.assertEqual(info["status"], "intact")

    def test_nft_final_drop_rule_counts_as_the_default(self):
        info = parse_nft_ruleset(NFT_FINAL_DROP)
        self.assertEqual((info["status"], info["policy"]), ("intact", "drop"))
        logged = NFT_FINAL_DROP.replace("counter packets", 'log prefix "in: " level info counter packets')
        self.assertEqual(parse_nft_ruleset(logged)["status"], "intact")

    def test_nft_open_ipv6_is_scored(self):
        info = parse_nft_ruleset(NFT_V4_ONLY)
        self.assertEqual((info["status"], info["policy"]), ("scored", "v4 only"))

    def test_nft_other_families_do_not_count(self):
        self.assertIsNone(parse_nft_ruleset(NFT_DROP.replace("table inet", "table bridge")))

    def test_nft_empty_is_not_a_policy(self):
        self.assertIsNone(parse_nft_ruleset(""))

    def test_nft_comment_characters_inside_quotes_are_kept(self):
        rules = (
            'counter packets 5 bytes 9 drop comment "default # drop; all"',
            'log prefix "fw #1; " drop',
            'counter drop comment "closing } brace"',
            'log prefix "in: \\"quoted\\"" counter packets 0 bytes 0 drop',
        )
        for rule in rules:
            with self.subTest(rule=rule):
                text = NFT_ACCEPT.replace("\t}\n", f"\t\t{rule}\n\t}}\n")
                info = parse_nft_ruleset(text)
                self.assertEqual(info["status"], "intact")
                self.assertEqual(info["policy"], "drop")

    def test_nft_unconditional_accept_with_hash_comment_overrides_drop_policy(self):
        text = NFT_DROP.replace(
            "\t}\n\tchain forward",
            '\t\taccept comment "allow #1"\n\t}\n\tchain forward',
        )
        info = parse_nft_ruleset(text)
        self.assertEqual(info["status"], "scored")

    def test_nft_commented_out_hook_is_not_an_input_chain(self):
        text = (
            "table inet filter {\n"
            "\tchain doc {\n"
            "\t\t# type filter hook input priority filter; policy drop;\n"
            "\t\tpolicy accept;\n"
            "\t}\n"
            "}\n"
        )
        self.assertIsNone(parse_nft_ruleset(text))

    def test_firewalld_state_variants(self):
        self.assertEqual(parse_firewalld_state("running\n"), "running")
        self.assertEqual(parse_firewalld_state("not running\n"), "stopped")

    def test_firewalld_targets(self):
        self.assertEqual(parse_firewalld_target(FIREWALLD_DROP), "DROP")
        self.assertEqual(parse_firewalld_target(FIREWALLD_ACCEPT), "ACCEPT")
        self.assertEqual(parse_firewalld_target(FIREWALLD_DEFAULT), "default")

    def test_ufw_status_and_default(self):
        self.assertIs(parse_ufw_status("Status: inactive\n"), False)
        self.assertIs(parse_ufw_status(UFW_VERBOSE_DENY), True)
        self.assertEqual(parse_ufw_default(UFW_VERBOSE_DENY), "deny")
        self.assertEqual(parse_ufw_default(UFW_VERBOSE_ALLOW), "allow")


class FirewallCollectTests(unittest.TestCase):
    def test_nft_drop_intact(self):
        runner = FakeRunner({tuple(NFT_ARGV): canned(NFT_ARGV, NFT_DROP)})
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "intact")
        self.assertIn("drop", plate.detail)
        self.assertIsNone(plate.error)

    def test_nft_accept_scored(self):
        runner = FakeRunner({tuple(NFT_ARGV): canned(NFT_ARGV, NFT_ACCEPT)})
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "scored")

    def test_nft_permission_is_unknown_not_intact(self):
        runner = FakeRunner(
            {
                tuple(NFT_ARGV): canned(
                    NFT_ARGV,
                    stderr="Operation not permitted (you must be root)",
                    returncode=1,
                )
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "unknown")
        self.assertNotEqual(plate.status, "intact")
        self.assertIsNotNone(plate.error)

    def test_firewalld_drop_intact(self):
        runner = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, FIREWALLD_DROP),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "intact")
        self.assertIn("firewalld running", plate.evidence)

    def test_firewalld_accept_scored(self):
        runner = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, FIREWALLD_ACCEPT),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "scored")

    def test_firewalld_default_target_intact(self):
        runner = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n"),
                tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, FIREWALLD_DEFAULT),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "intact")

    def test_firewalld_rules_are_judged_by_the_zone(self):
        for listing, status in ((FIREWALLD_DEFAULT, "intact"), (FIREWALLD_ACCEPT, "scored")):
            runner = FakeRunner(
                {
                    tuple(NFT_ARGV): canned(NFT_ARGV, NFT_FIREWALLD),
                    tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n"),
                    tuple(FIREWALLD_LIST_ARGV): canned(FIREWALLD_LIST_ARGV, listing),
                }
            )
            self.assertEqual(collect_firewall(runner).status, status)
        alone = FakeRunner({tuple(NFT_ARGV): canned(NFT_ARGV, NFT_FIREWALLD)})
        self.assertEqual(collect_firewall(alone).status, "intact")

    def test_unread_default_policy_is_unknown(self):
        ufw = FakeRunner({tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\n")})
        firewalld = FakeRunner(
            {tuple(FIREWALLD_STATE_ARGV): canned(FIREWALLD_STATE_ARGV, "running\n")}
        )
        for runner in (ufw, firewalld):
            plate = collect_firewall(runner)
            self.assertEqual(plate.status, "unknown")
            self.assertIn("default policy not read", plate.error)

    def test_firewalld_stopped_is_broken(self):
        runner = FakeRunner(
            {
                tuple(FIREWALLD_STATE_ARGV): canned(
                    FIREWALLD_STATE_ARGV, "not running\n", returncode=252
                )
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "broken")
        self.assertIn("firewalld not running", plate.evidence)

    def test_ufw_deny_intact(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\n"),
                tuple(UFW_VERBOSE_ARGV): canned(UFW_VERBOSE_ARGV, UFW_VERBOSE_DENY),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "intact")
        self.assertIn("deny", plate.detail)

    def test_ufw_allow_scored(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: active\n"),
                tuple(UFW_VERBOSE_ARGV): canned(UFW_VERBOSE_ARGV, UFW_VERBOSE_ALLOW),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "scored")

    def test_ufw_inactive_is_broken(self):
        runner = FakeRunner(
            {tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: inactive\n")}
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "broken")
        self.assertIn("ufw inactive", plate.evidence)

    def test_ufw_needs_root_is_unknown(self):
        runner = FakeRunner(
            {
                tuple(UFW_STATUS_ARGV): canned(
                    UFW_STATUS_ARGV,
                    stderr="ERROR: You need to be root to run this script",
                    returncode=1,
                )
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "unknown")

    def test_no_tool_is_unknown(self):
        plate = collect_firewall(FakeRunner({}))
        self.assertEqual(plate.status, "unknown")
        self.assertIn("no firewall tool", plate.error)

    def test_permission_plus_inactive_stays_unknown(self):
        runner = FakeRunner(
            {
                tuple(NFT_ARGV): canned(
                    NFT_ARGV, stderr="permission denied", returncode=1
                ),
                tuple(UFW_STATUS_ARGV): canned(UFW_STATUS_ARGV, "Status: inactive\n"),
            }
        )
        plate = collect_firewall(runner)
        self.assertEqual(plate.status, "unknown")
