import re
from dataclasses import dataclass

from shieldwall.commands import (
    FIREWALLD_LIST_ARGV,
    FIREWALLD_STATE_ARGV,
    NFT_ARGV,
    UFW_STATUS_ARGV,
    UFW_VERBOSE_ARGV,
)
from shieldwall.model import Plate, unknown_plate
from shieldwall.runner import access_denied

_NFT_TABLE = re.compile(r"\btable\s+(?:(ip6?|inet|arp|bridge|netdev)\s+)?(\S+)\s*\{")
_NFT_CHAIN = re.compile(r"\bchain\s+(\S+)\s*\{")
_NFT_HOOK = re.compile(r"\btype\s+filter\s+hook\s+input\b")
_NFT_POLICY = re.compile(r"\bpolicy\s+(accept|drop)\b")
_NFT_BRACE = re.compile(r"[{}]")
# A rule with no conditions decides for every packet that got that far.
_NFT_CATCH_ALL = re.compile(
    r"(?:(?:counter(?: packets \d+ bytes \d+)?"
    r'|log(?: prefix "(?:[^"\\]|\\.)*")?(?: level \w+)?(?: flags [\w ,]+)?)\s+)*'
    r'(accept|drop|reject)(?: with [\w -]+)?(?: comment "(?:[^"\\]|\\.)*")?'
)
_UFW_STATUS = re.compile(r"Status:\s*(active|inactive)", re.IGNORECASE)
_UFW_DEFAULT = re.compile(r"Default:\s*([A-Za-z]+)\s*\(incoming\)", re.IGNORECASE)
_FWD_TARGET = re.compile(r"^\s*target:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)


@dataclass
class NftChain:
    family: str
    table: str
    name: str
    verdict: str


def _mask_nft_comments(text: str) -> str:
    """Blank out # comments and structural punctuation inside quotes, keeping offsets."""
    chars = list(text)
    quoted = comment = False
    i = 0
    while i < len(chars):
        ch = text[i]
        if comment:
            if ch == "\n":
                comment = False
            else:
                chars[i] = " "
        elif quoted:
            if ch == "\\" and i + 1 < len(chars):
                if text[i + 1] in "{};":
                    chars[i + 1] = " "
                i += 2
                continue
            if ch == '"':
                quoted = False
            elif ch in "{};":
                chars[i] = " "
        elif ch == '"':
            quoted = True
        elif ch == "#":
            comment = True
            chars[i] = " "
        i += 1
    return "".join(chars)


def _nft_blocks(text: str, opening: re.Pattern) -> list[tuple[re.Match, str]]:
    """Each block the pattern opens, with the text between its braces."""
    found = []
    start = opening.search(text)
    while start:
        depth = 1
        end = close = len(text)
        for brace in _NFT_BRACE.finditer(text, start.end()):
            depth += 1 if brace.group() == "{" else -1
            if depth == 0:
                close, end = brace.span()
                break
        found.append((start, text[start.end() : close]))
        start = opening.search(text, end)
    return found


def _nft_verdict(body: str) -> str:
    """What an input chain does with a packet that no specific rule picked up."""
    for raw in re.split(r"[\n;]", body):
        rule = _NFT_CATCH_ALL.fullmatch(raw.strip())
        if rule:
            return rule.group(1)
    policy = _NFT_POLICY.search(body)
    return policy.group(1) if policy else "accept"


def nft_input_chains(text: str) -> list[NftChain]:
    text = _mask_nft_comments(text)
    found: list[NftChain] = []
    for table, body in _nft_blocks(text, _NFT_TABLE):
        family = table.group(1) or "ip"
        if family not in ("ip", "ip6", "inet"):
            continue
        for chain, rules in _nft_blocks(body, _NFT_CHAIN):
            if _NFT_HOOK.search(rules):
                found.append(NftChain(family, table.group(2), chain.group(1), _nft_verdict(rules)))
    return found


def parse_nft_ruleset(text: str) -> dict | None:
    chains = nft_input_chains(text)
    if not chains:
        return None
    # A drop in any input chain is final, so one dropping chain covers its family.
    closed = [chain for chain in chains if chain.verdict != "accept"]
    v4 = any(chain.family in ("ip", "inet") for chain in closed)
    v6 = any(chain.family in ("ip6", "inet") for chain in closed)
    if v4 and v6:
        status, policy = "intact", closed[0].verdict
    elif v4 or v6:
        status, policy = "scored", "v4 only" if v4 else "v6 only"
    else:
        status, policy = "scored", "accept"
    return {
        "backend": "nft",
        "status": status,
        "policy": policy,
        "chains": [f"{chain.family} {chain.name}: {chain.verdict}" for chain in chains],
        "firewalld": any(chain.table == "firewalld" for chain in chains),
    }


def parse_firewalld_state(text: str) -> str | None:
    low = text.lower()
    if "not running" in low:
        return "stopped"
    if re.search(r"\brunning\b", low):
        return "running"
    return None


def parse_firewalld_target(text: str) -> str | None:
    match = _FWD_TARGET.search(text)
    if not match:
        return None
    return match.group(1)


def parse_ufw_status(text: str) -> bool | None:
    match = _UFW_STATUS.search(text)
    if not match:
        return None
    return match.group(1).lower() == "active"


def parse_ufw_default(text: str) -> str | None:
    match = _UFW_DEFAULT.search(text)
    if not match:
        return None
    return match.group(1).lower()


def _nft_plate(info: dict) -> Plate:
    policy = info["policy"]
    return Plate(
        name="firewall",
        status=info["status"],
        headline="nft enabled",
        detail=f"{policy} in",
        evidence=[
            f"nft input policy {policy}",
            "chains: " + ", ".join(info["chains"]),
        ],
    )


def _policy_unknown(headline: str, tool: str, reason: str) -> Plate:
    return Plate(
        name="firewall",
        status="unknown",
        headline=headline,
        detail="policy unknown",
        evidence=[tool, reason],
        error=f"{tool}, {reason}",
    )


def _firewalld_plate(policy: str | None) -> Plate:
    if policy is None:
        return _policy_unknown("fwd running", "firewalld running", "default policy not read")
    norm = policy.lower().strip("%")
    if norm in ("drop", "reject", "default"):
        shown = "drop" if norm == "drop" else "reject"
        return Plate(
            name="firewall",
            status="intact",
            headline="fwd running",
            detail=f"{shown} in",
            evidence=["firewalld running", f"target {shown}"],
        )
    if norm == "accept":
        return Plate(
            name="firewall",
            status="scored",
            headline="fwd running",
            detail="accept in",
            evidence=["firewalld running", "target accept"],
        )
    return _policy_unknown("fwd running", "firewalld running", f"target {norm}")


def _ufw_plate(policy: str | None) -> Plate:
    if policy in ("deny", "reject", "drop"):
        return Plate(
            name="firewall",
            status="intact",
            headline="ufw active",
            detail=f"{policy} in",
            evidence=["ufw active", f"default incoming {policy}"],
        )
    if policy in ("allow", "accept"):
        return Plate(
            name="firewall",
            status="scored",
            headline="ufw active",
            detail="allow in",
            evidence=["ufw active", "default incoming allow"],
        )
    return _policy_unknown("ufw active", "ufw active", "default policy not read")


def collect_firewall(runner) -> Plate:
    errors: list[str] = []
    saw_tool = False
    disabled: list[str] = []
    firewalld_rules = None

    nft = runner.run(NFT_ARGV)
    if not nft.not_found:
        saw_tool = True
        if nft.timed_out:
            errors.append("nft timed out")
        elif access_denied(nft):
            errors.append("nft: permission denied")
        elif nft.returncode == 0:
            info = parse_nft_ruleset(nft.stdout)
            if info is None:
                disabled.append("nft has no input policy")
            elif not info["firewalld"]:
                return _nft_plate(info)
            else:
                # firewalld ends its chain in a reject even when the zone accepts everything,
                # so the zone's own target has the last word.
                firewalld_rules = info
        else:
            errors.append(f"nft exited {nft.returncode}")

    state = runner.run(FIREWALLD_STATE_ARGV)
    if not state.not_found:
        saw_tool = True
        blob = state.blob()
        if state.timed_out:
            errors.append("firewall-cmd timed out")
        elif access_denied(state):
            errors.append("firewall-cmd: permission denied")
        else:
            kind = parse_firewalld_state(blob)
            if kind == "running":
                listing = runner.run(FIREWALLD_LIST_ARGV)
                policy = None
                if (
                    not listing.not_found
                    and not listing.timed_out
                    and not access_denied(listing)
                    and listing.returncode == 0
                ):
                    policy = parse_firewalld_target(listing.stdout)
                return _firewalld_plate(policy)
            if kind == "stopped":
                disabled.append("firewalld not running")
            else:
                errors.append("firewall-cmd state unreadable")

    if firewalld_rules is not None:
        return _nft_plate(firewalld_rules)

    ufw = runner.run(UFW_STATUS_ARGV)
    if not ufw.not_found:
        saw_tool = True
        blob = ufw.blob()
        if ufw.timed_out:
            errors.append("ufw timed out")
        elif access_denied(ufw):
            errors.append("ufw: permission denied")
        else:
            active = parse_ufw_status(blob)
            if active is True:
                verbose = runner.run(UFW_VERBOSE_ARGV)
                policy = parse_ufw_default(blob)
                if (
                    not verbose.not_found
                    and not verbose.timed_out
                    and not access_denied(verbose)
                    and verbose.returncode == 0
                ):
                    policy = parse_ufw_default(verbose.blob()) or policy
                return _ufw_plate(policy)
            if active is False:
                disabled.append("ufw inactive")
            else:
                errors.append("ufw status unreadable")

    if errors:
        return unknown_plate("firewall", errors[0], "unreadable")
    if disabled:
        return Plate(
            name="firewall",
            status="broken",
            headline="disabled",
            detail="no policy",
            evidence=disabled,
        )
    if not saw_tool:
        return unknown_plate("firewall", "no firewall tool found", "no tool")
    return unknown_plate("firewall", "firewall state unknown", "no policy")
