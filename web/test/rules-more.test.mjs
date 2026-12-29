import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AREAS,
  STATUSES,
  buildReport,
  checkFirewall,
  checkPorts,
  checkSecrets,
  checkSsh,
  checkUpdates,
  isLocal,
  nftInputChains,
  parseAllowlist,
  parseSs,
  pendingUpdates,
  readSshLog,
  scanSecrets,
  score,
} from "../src/rules.js";

const SS = "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n";
const listener = (port, addr = "0.0.0.0", program = "") =>
  `tcp LISTEN 0 128 ${addr.includes(":") ? `[${addr}]` : addr}:${port} ${addr.includes(":") ? "[::]:*" : "0.0.0.0:*"}` +
  (program ? ` users:(("${program}",pid=1,fd=3))` : "");

test("status and area constants keep their public order", () => {
  assert.deepEqual(STATUSES, ["intact", "scored", "broken", "unknown"]);
  assert.deepEqual(AREAS, ["firewall", "ports", "ssh", "updates", "secrets"]);
});

test("score caps at 100 and buildReport preserves area order and score", () => {
  assert.equal(score([]), 0);
  assert.equal(score(["intact", "intact", "intact", "intact", "intact", "intact"]), 100);
  assert.equal(score(["broken", "unknown", "scored"]), 10);

  const allClean = {
    secrets: "APP_ENV=production",
    updates: "Listing... Done",
    ssh: "-- No entries --",
    ports: SS,
    allow: "22/tcp",
    firewall: "Status: active\nDefault: deny (incoming)",
  };
  const clean = buildReport(allClean);
  assert.deepEqual(clean.plates.map((p) => p.area), AREAS);
  assert.equal(clean.score, 100);
  assert.ok(clean.plates.every((p) => p.status === "intact" && !("blank" in p)));

  const mixed = buildReport({
    firewall: "Status: active\nDefault: deny (incoming)",
    ports: SS + listener(9999) + "\n",
    allow: "22",
    ssh: "Oct 16 03:12:01 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
    updates: "",
    secrets: "APP_ENV=prod",
  });
  assert.deepEqual(mixed.plates.map((p) => p.status), ["intact", "broken", "scored", "unknown", "intact"]);
  assert.equal(mixed.score, 50);
});

test("nftInputChains handles bare snippets, verdicts and non-ip families", () => {
  assert.deepEqual(
    nftInputChains("chain input { type filter hook input priority 0; policy drop; }"),
    [{ family: "inet", name: "input", verdict: "drop" }]
  );

  const bridge = "table bridge f {\n  chain input { type filter hook input priority 0; policy drop; }\n}\n";
  assert.deepEqual(nftInputChains(bridge), []);
  const bridgeResult = checkFirewall(bridge);
  assert.equal(bridgeResult.status, "broken");
  assert.deepEqual(bridgeResult.evidence, ["nftables: no rules for incoming traffic"]);

  const forwardOnly = "table inet f { chain forward { type filter hook forward priority 0; policy drop; } }";
  assert.deepEqual(nftInputChains(forwardOnly), []);
  assert.equal(checkFirewall(forwardOnly).status, "broken");

  const rejectChain =
    "table inet f { chain input { type filter hook input priority 0; policy accept;\n reject with icmpx admin-prohibited } }";
  assert.deepEqual(nftInputChains(rejectChain), [{ family: "inet", name: "input", verdict: "reject" }]);
  assert.equal(checkFirewall(rejectChain).status, "intact");
});

test("checkFirewall iptables, firewalld state-only and ufw drop/reject branches", () => {
  const iptables = checkFirewall("-P INPUT ACCEPT\nChain INPUT (policy ACCEPT)\n*filter\n");
  assert.equal(iptables.status, "unknown");
  assert.match(iptables.found, /iptables/);
  assert.match(iptables.advice, /nft list ruleset/);
  assert.ok(!("blank" in iptables));

  const stateOnly = checkFirewall("running\n");
  assert.equal(stateOnly.status, "unknown");
  assert.match(stateOnly.advice, /firewall-cmd --list-all/);
  assert.deepEqual(stateOnly.evidence, ["running"]);

  const pctReject = checkFirewall("running\ntarget: %%REJECT%%\n");
  assert.equal(pctReject.status, "intact");
  assert.deepEqual(pctReject.evidence, ["target: %%REJECT%%"]);

  for (const policy of ["drop", "reject"]) {
    const ufw = checkFirewall(`Status: active\nDefault: ${policy} (incoming)`);
    assert.equal(ufw.status, "intact");
    assert.deepEqual(ufw.evidence, ["Status: active", `Default: ${policy} (incoming)`]);
  }
  const notVerbose = checkFirewall("Status: active\n");
  assert.equal(notVerbose.status, "unknown");
  assert.deepEqual(notVerbose.evidence, ["Status: active"]);
});

test("parseAllowlist plain, commented and TOML inline-table forms", () => {
  const plain = parseAllowlist("# expected\n0, 65535; :8080 53/UDP 443/TCP\n22 # ssh\n");
  assert.equal(plain.any.has(0), true);
  assert.equal(plain.any.has(65535), true);
  assert.equal(plain.any.has(8080), true);
  assert.equal(plain.any.has(22), true);
  assert.equal(plain.udp.has(53), true);
  assert.equal(plain.tcp.has(443), true);
  assert.equal(plain.tcp.has(22), false);

  const toml = parseAllowlist(
    [
      "[ports]",
      'allow = [22, "443/tcp", { port = 8080, proto = "TCP" }, { port = 53 }] # comment',
      "",
      "[ports.proto]",
      "udp = [\"5353\", '546']",
    ].join("\n")
  );
  assert.equal(toml.any.has(22), true);
  assert.equal(toml.any.has(53), true);
  assert.equal(toml.tcp.has(443), true);
  assert.equal(toml.tcp.has(8080), true);
  assert.equal(toml.udp.has(8080), false);
  assert.equal(toml.udp.has(5353), true);
  assert.equal(toml.udp.has(546), true);

  const dedup = parseAllowlist("22, 22/tcp, 22");
  assert.equal(dedup.any.size, 1);
  assert.equal(dedup.tcp.size, 1);

  for (const bad of ["65536", "-1", "22/sctp", "[ports]\nallow = '22'", "[[ports]]\nallow = [22]", '"22']) {
    assert.throws(() => parseAllowlist(bad), undefined, bad);
  }

  const viaPorts = checkPorts(SS + "tcp LISTEN 0 1 0.0.0.0:22 *:*\nudp UNCONN 0 0 0.0.0.0:22 *:*\n", "[ports]\nallow = [22]\n");
  assert.equal(viaPorts.status, "intact");
});

test("isLocal rejects malformed or non-loopback addresses and trims input", () => {
  for (const good of [" 127.0.0.1 ", "LOCALHOST", "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1"]) {
    assert.equal(isLocal(good), true, good);
  }
  for (const bad of ["::", "::7f00:1", "127.01.0.1", "::ffff:127.0.0.999", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8", "256.1.1.1", "localhost."]) {
    assert.equal(isLocal(bad), false, bad);
  }
});

test("parseSs reports flags, program defaults, scopes and unread rows", () => {
  const badLine = "tcp LISTEN 0 128 0.0.0.0:bad 0.0.0.0:*";
  const out = parseSs(
    [
      SS.trim(),
      'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
      "UNCONN 0 0 127.0.0.1%lo:53 0.0.0.0:*",
      "tcp6 LISTEN 0 128 [::]:443 [::]:*",
      badLine,
      "tcp ESTAB 0 0 10.0.0.2:22 198.51.100.4:5",
    ].join("\n")
  );
  assert.equal(out.recognised, true);
  assert.equal(out.other, true);
  assert.equal(out.netstat, false);
  assert.deepEqual(out.unread, [badLine]);
  assert.deepEqual(
    out.listeners.map((l) => [l.proto, l.port, l.host, l.program]),
    [
      ["tcp", 22, "0.0.0.0", "sshd"],
      ["udp", 53, "127.0.0.1", ""],
      ["tcp", 443, "::", ""],
    ]
  );

  const netstatOnly = parseSs("tcp 0 0 0.0.0.0:3306 0.0.0.0:* LISTEN 812/mysqld");
  assert.equal(netstatOnly.netstat, true);
  assert.equal(netstatOnly.recognised, false);
});

test("checkPorts found messages, evidence ordering and unread handling", () => {
  for (const [ports, allow, expected] of [
    [SS + listener(22), "22", "The one open port is on your list."],
    [SS + listener(22) + "\n" + listener(443), "22,443", "Both open ports are on your list."],
    [SS + listener(22) + "\n" + listener(443) + "\n" + listener(80), "22,443,80", "All 3 open ports are on your list."],
  ]) {
    const res = checkPorts(ports, allow);
    assert.equal(res.status, "intact");
    assert.equal(res.found, expected);
    assert.equal(res.advice, "Check again after you install something new.");
  }

  const empty = checkPorts(SS, "22");
  assert.deepEqual([empty.status, empty.found, empty.evidence], ["intact", "Nothing is listening.", []]);

  const localOnly = checkPorts(SS + listener(5432, "127.0.0.1", "postgres"), "22");
  assert.equal(localOnly.status, "intact");
  assert.match(localOnly.found, /this machine only/);

  const rows = [];
  for (let p = 9001; p <= 9006; p++) rows.push(listener(p));
  rows.push(listener(22), listener(5432, "127.0.0.1"));
  const many = checkPorts(SS + rows.join("\n"), "22");
  assert.equal(many.status, "broken");
  assert.ok(many.found.includes("9001, 9002, 9003, 9004 and 2 more"));
  assert.equal(many.evidence.length, 8);
  assert.ok(many.evidence.slice(0, 6).every((e) => e.endsWith("(not on your list)")));
  assert.ok(many.evidence[6].endsWith("(expected)"));
  assert.ok(many.evidence[7].endsWith("(this machine only)"));

  const badRow = "tcp LISTEN 0 128 0.0.0.0:mysql 0.0.0.0:*";
  const partialUnread = checkPorts(SS + listener(9999) + "\n" + badRow, "22");
  assert.equal(partialUnread.status, "broken");
  assert.ok(partialUnread.evidence.some((l) => l === `couldn’t read: ${badRow}`));

  const onlyUnread = checkPorts(SS + badRow, "22");
  assert.equal(onlyUnread.status, "unknown");
  assert.ok(onlyUnread.found.includes("1 line"));
  assert.match(onlyUnread.advice, /sudo ss -tulpn/);

  const badAllow = checkPorts(SS + listener(22), "22/tcp/extra");
  assert.equal(badAllow.status, "unknown");
  assert.ok(badAllow.found.includes("22/tcp/extra"));

  const netstat = checkPorts("Proto Recv-Q Send-Q Local Address\ntcp 0 0 0.0.0.0:80 0.0.0.0:* LISTEN 1/x", "80");
  assert.equal(netstat.status, "unknown");
  assert.match(netstat.found, /netstat/);
});

test("readSshLog repeat, PAM/Invalid merge and recognition edge cases", () => {
  const pam = "Oct 16 03:12:01 h sshd[9]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9";
  assert.equal(readSshLog(`${pam}\n${pam}`).bad.length, 2);

  const mixed = [
    "Oct 16 03:12:01 h sshd[9]: Invalid user a from 203.0.113.9 port 1",
    "Oct 16 03:12:02 h sshd[9]: Invalid user b from 203.0.113.9 port 2",
    "Oct 16 03:12:03 h sshd[9]: Invalid user c from 203.0.113.9 port 3",
    pam,
  ].join("\n");
  assert.equal(readSshLog(mixed).bad.length, 3);

  const acceptedRepeat =
    "Oct 16 03:12:01 h sshd[1]: message repeated 0003 times: [ Accepted password for u from 198.51.100.1 port 1 ssh2]";
  assert.deepEqual(readSshLog(acceptedRepeat).good, ["198.51.100.1", "198.51.100.1", "198.51.100.1"]);

  assert.equal(readSshLog("hello world").recognised, false);
  const emptyLog = readSshLog("-- No entries --");
  assert.deepEqual([emptyLog.recognised, emptyLog.good.length, emptyLog.bad.length], [true, 0, 0]);
  const emptyCheck = checkSsh("-- No entries --");
  assert.equal(emptyCheck.status, "intact");
  assert.deepEqual(emptyCheck.evidence, ["failed logins: 0", "successful logins: 0"]);
});

test("checkSsh source summary caps at five and handles permission hints", () => {
  const linesFor = (counts) =>
    counts
      .flatMap((n, idx) =>
        Array.from(
          { length: n },
          (_, k) => `Oct 16 03:12:00 h sshd[${100 + idx * 10 + k}]: Failed password for u from 10.0.0.${idx + 1} port 1 ssh2`
        )
      )
      .join("\n");

  const sixSources = checkSsh(linesFor([3, 2, 1, 1, 1, 1]));
  assert.equal(sixSources.status, "scored");
  assert.deepEqual(sixSources.evidence.slice(0, 6), [
    "failed logins: 9",
    "  3 from 10.0.0.1",
    "  2 from 10.0.0.2",
    "  1 from 10.0.0.3",
    "  1 from 10.0.0.4",
    "  1 from 10.0.0.5",
  ]);
  assert.equal(sixSources.evidence[6], "  and 1 more address");

  const sevenSources = checkSsh(linesFor([1, 1, 1, 1, 1, 1, 1]));
  assert.equal(sevenSources.evidence[6], "  and 2 more addresses");

  const hint = "Hint: You are currently not seeing messages from other users and the system.";
  assert.equal(checkSsh(hint).status, "unknown");
  const withLogin = checkSsh(hint + "\n" + linesFor([1]));
  assert.equal(withLogin.status, "scored");
});

test("pendingUpdates and checkUpdates backend evidence, caps and error lines", () => {
  assert.deepEqual(pendingUpdates("Listing...\nopenssl/stable 3 amd64\nW: Warning/foo\nN: Note\n"), {
    tool: "apt",
    names: ["openssl"],
  });
  assert.deepEqual(pendingUpdates("Repositories loaded."), { tool: "dnf", names: [] });
  assert.equal(checkUpdates("Repositories loaded.").status, "intact");
  assert.deepEqual(checkUpdates("Repositories loaded.").evidence, ["0 waiting (dnf)"]);

  assert.deepEqual(pendingUpdates(":: Syncing\nlinux 1 -> 2\nvim 2 -> 3\n"), {
    tool: "pacman",
    names: ["linux", "vim"],
  });

  const tenPac = checkUpdates(Array.from({ length: 10 }, (_, i) => `p${i} 1 -> 2`).join("\n"));
  assert.equal(tenPac.status, "scored");
  assert.equal(tenPac.evidence.length, 10);
  assert.equal(tenPac.evidence[0], "10 waiting (pacman)");
  assert.equal(tenPac.evidence[9], "  and 2 more");
  assert.match(tenPac.advice, /sudo pacman -Syu/);

  assert.match(checkUpdates("Listing...\nbash/stable 1 amd64").advice, /sudo apt upgrade/);
  assert.match(checkUpdates("Last metadata expiration check: now\nbash.x86_64 1 updates").advice, /sudo dnf upgrade/);
  assert.equal(checkUpdates("Listing... Done\nError: Failed to fetch\n").status, "unknown");
  assert.equal(checkUpdates("Failed to fetch packages\n").status, "unknown");
});

test("scanSecrets and checkSecrets known labels, line numbers and caps", () => {
  const lines = [
    "x xoxb-1234567890",
    "x AIza" + "A".repeat(35),
    "x rk_live_" + "a".repeat(16),
    "x sk-" + "a".repeat(20),
    "x glpat-" + "b".repeat(20),
    "x npm_" + "c".repeat(36),
  ];
  const hits = scanSecrets(lines.join("\n"));
  assert.deepEqual(
    hits.map((h) => h.kind),
    ["Slack token", "Google API key", "Stripe live key", "AI service key", "GitLab token", "npm token"]
  );
  assert.deepEqual(hits.map((h) => h.line), [1, 2, 3, 4, 5, 6]);

  assert.deepEqual(scanSecrets("ok\r\n\r\n" + "AKIA" + "A".repeat(16) + "\r\n"), [
    { line: 3, kind: "AWS access key" },
  ]);

  const url = checkSecrets("DATABASE_URL=postgres://app:hunter2hunter2@db/app");
  assert.deepEqual(url.evidence, ["line 1: password in a web address"]);
  assert.doesNotMatch(JSON.stringify(url), /hunter2/);

  const one = checkSecrets("password = hunter2hunter2");
  assert.equal(one.found, "1 line holds what looks like a password or key.");
  assert.deepEqual(one.evidence, ["line 1: password, key or token written out"]);

  const fiftyThree = checkSecrets(Array.from({ length: 53 }, (_, i) => `KEY_${i}=AKIAIOSFODNN7EXAMPLE`).join("\n"));
  assert.equal(fiftyThree.status, "broken");
  assert.equal(fiftyThree.found, "53 lines hold what looks like a password or key.");
  assert.equal(fiftyThree.evidence.length, 51);
  assert.equal(fiftyThree.evidence[50], "and 3 more");
});
