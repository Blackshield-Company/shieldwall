// Shieldwall’s checks. Pure functions over pasted text: no page access, no storage, no network.
// Every check answers one of four things:
//   intact  = fine, scored = could be tighter, broken = fix it, unknown = couldn’t tell.
// A check that can’t read its input must say unknown. It never says intact by default.

export const STATUSES = ["intact", "scored", "broken", "unknown"];
export const AREAS = ["firewall", "ports", "ssh", "updates", "secrets"];
const POINTS = { intact: 20, scored: 10, broken: 0, unknown: 0 };
const SSH_BROKEN_AT = 10;

const rows = (text) => String(text || "").split(/\r?\n/);
const blank = (text) => !text || !String(text).trim();
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const result = (area, status, found, advice, evidence = []) => ({ area, status, found, advice, evidence });
const nothing = (area, help) => ({ ...result(area, "unknown", "You didn’t paste anything here.", help), blank: true });

export function score(statuses) {
  return Math.min(100, statuses.reduce((sum, s) => sum + POINTS[s], 0));
}

// ---------- firewall ----------
const FIREWALL_HELP = "Paste the output of one of the firewall commands above.";
const DEFAULT_DENY = "Block incoming traffic by default, then allow only what you serve. With ufw, allow SSH first so you don’t lock yourself out: sudo ufw allow ssh, sudo ufw default deny incoming, sudo ufw enable.";
const DENY_INSTEAD = "Set the default for incoming traffic to deny or drop, then allow only what you serve. Allow SSH first so you don’t lock yourself out.";
const FIREWALL_OK = "Look over the services you allow now and then.";

// Every "<opening> { ... }" in the text: the match, and what stands between its braces.
function blocks(text, opening) {
  const out = [], re = new RegExp(opening.source + "\\s*\\{", "g");
  for (let m; (m = re.exec(text));) {
    let depth = 1, i = re.lastIndex;
    for (; i < text.length && depth; i++) depth += text[i] === "{" ? 1 : text[i] === "}" ? -1 : 0;
    out.push({ m, body: text.slice(re.lastIndex, depth ? i : i - 1) });
    re.lastIndex = i;
  }
  return out;
}

const chainsIn = (body, family) => blocks(body, /\bchain\s+(\S+)/).map((c) => ({ family, name: c.m[1], body: c.body }));

// What an input chain does with a packet that no specific rule picked up.
const CATCH_ALL = /^(?:(?:counter(?: packets \d+ bytes \d+)?|log(?: prefix "(?:[^"\\]|\\.)*")?(?: level \w+)?(?: flags [\w ,]+)?)\s+)*(accept|drop|reject)(?: with [\w -]+)?(?: comment "(?:[^"\\]|\\.)*")?$/;

// Blank out # comments and braces/semicolons inside quotes without shifting offsets.
function maskNftComments(text) {
  const chars = text.split("");
  let quoted = false, comment = false;
  for (let i = 0; i < chars.length; i++) {
    const ch = text[i];
    if (comment) {
      if (ch === "\n") comment = false;
      else chars[i] = " ";
    } else if (quoted) {
      if (ch === "\\" && i + 1 < chars.length) {
        if ("{};".includes(text[i + 1])) chars[i + 1] = " ";
        i++;
        continue;
      }
      if (ch === '"') quoted = false;
      else if ("{};".includes(ch)) chars[i] = " ";
    } else if (ch === '"') quoted = true;
    else if (ch === "#") { comment = true; chars[i] = " "; }
  }
  return chars.join("");
}

export function nftInputChains(input) {
  const text = maskNftComments(String(input || ""));
  const tables = blocks(text, /\btable\s+(?:(ip6?|inet|arp|bridge|netdev)\s+)?\S+/);
  const chains = tables.length
    ? tables.flatMap((t) => chainsIn(t.body, t.m[1] || "ip"))
    : chainsIn(text, "inet");
  const inputs = [];
  for (const c of chains) {
    if (!["ip", "ip6", "inet"].includes(c.family)) continue;
    if (!/\btype\s+filter\s+hook\s+input\b/.test(c.body)) continue;
    const policy = /\bpolicy\s+(accept|drop)\b/.exec(c.body);
    let verdict = policy ? policy[1] : "accept";
    for (const raw of c.body.split(/[\n;]/)) {
      const m = CATCH_ALL.exec(raw.trim());
      if (m) { verdict = m[1]; break; }
    }
    inputs.push({ family: c.family, name: c.name, verdict });
  }
  return inputs;
}

function nftResult(inputs) {
  // In nftables a drop in any chain is final, so one dropping chain covers its family.
  const covers = (v6) => inputs.some((c) => c.verdict !== "accept" && (c.family === "inet" || (c.family === "ip6") === v6));
  const v4 = covers(false), v6 = covers(true);
  const evidence = inputs.map((c) => `${c.family} ${c.name}: ${c.verdict} by default`);
  if (v4 && v6) return result("firewall", "intact", "nftables blocks incoming traffic by default.", FIREWALL_OK, evidence);
  if (v4 !== v6) {
    const [on, off] = v4 ? ["IPv4", "IPv6"] : ["IPv6", "IPv4"];
    return result("firewall", "scored", `nftables blocks incoming ${on} by default, but not ${off}.`, `Give ${off} the same rules, or put both in one inet table. If this server has no ${off} address, you can leave it.`, evidence);
  }
  return result("firewall", "scored", "nftables is loaded, but it lets incoming traffic in by default.", DENY_INSTEAD, evidence);
}

function ufwResult(text) {
  const m = /Default:\s*([A-Za-z]+)\s*\(incoming\)/i.exec(text);
  const policy = m && m[1].toLowerCase();
  if (!policy) return result("firewall", "unknown", "ufw is on, but this output doesn’t show its default for incoming traffic.", "Run sudo ufw status verbose and paste that. Plain ufw status leaves the default out.", ["Status: active"]);
  const evidence = ["Status: active", `Default: ${policy} (incoming)`];
  if (["deny", "reject", "drop"].includes(policy)) return result("firewall", "intact", "ufw is on and blocks incoming traffic by default.", FIREWALL_OK, evidence);
  return result("firewall", "scored", "ufw is on, but it lets incoming traffic in by default.", DENY_INSTEAD, evidence);
}

function firewalldResult(target) {
  if (!target) return result("firewall", "unknown", "firewalld is running, but this output doesn’t show what it does with incoming traffic.", "Run sudo firewall-cmd --list-all and paste that.", ["running"]);
  const t = target.toLowerCase().replace(/%/g, "");
  const evidence = [`target: ${target}`];
  if (["default", "reject", "drop"].includes(t)) return result("firewall", "intact", "firewalld is on and turns incoming traffic away by default.", FIREWALL_OK, evidence);
  if (t === "accept") return result("firewall", "scored", "firewalld is on, but this zone accepts all incoming traffic.", "Move the interface to a stricter zone, such as public, and allow only what you serve.", evidence);
  return result("firewall", "unknown", "firewalld is on, but Shieldwall doesn’t know this zone’s target.", FIREWALL_HELP, evidence);
}

export function checkFirewall(text) {
  if (blank(text)) return nothing("firewall", FIREWALL_HELP);
  const inputs = nftInputChains(text);
  if (inputs.length) return nftResult(inputs);
  const off = [];
  const ufw = /Status:\s*(active|inactive)/i.exec(text);
  if (ufw && ufw[1].toLowerCase() === "active") return ufwResult(text);
  if (ufw) off.push("ufw: inactive");
  const target = /^\s*target:\s*(\S+)\s*$/im.exec(text);
  const stopped = /\bnot running\b/i.test(text);
  if (target || (!stopped && /^\s*running\s*$/im.test(text))) return firewalldResult(target && target[1]);
  if (stopped) off.push("firewalld: not running");
  if (/^\s*table\s+\S+/m.test(text)) off.push("nftables: no rules for incoming traffic");
  if (off.length) return result("firewall", "broken", "Nothing is filtering incoming traffic.", DEFAULT_DENY, off);
  if (/^\s*(?:Chain INPUT|-P INPUT|\*filter)/m.test(text)) return result("firewall", "unknown", "That looks like iptables output, which Shieldwall can’t read.", "Run sudo nft list ruleset and paste that instead.");
  return result("firewall", "unknown", "Shieldwall couldn’t find a firewall in that text.", FIREWALL_HELP);
}

// ---------- open ports ----------
const PORTS_HELP = "Run sudo ss -tulpn and paste all of it.";

export function parseAllowlist(text) {
  const allow = { any: new Set(), tcp: new Set(), udp: new Set(), size: 0 };
  const add = (raw, proto) => {
    const port = /^\d{1,5}$/.test(raw) ? Number(raw) : NaN;
    if (!(port <= 65535) || (proto !== undefined && proto !== "tcp" && proto !== "udp")) {
      throw new Error(proto !== undefined ? `${raw}/${proto}` : String(raw));
    }
    allow[proto || "any"].add(port);
    allow.size++;
  };
  const unquote = (s) => {
    const t = String(s).trim();
    if (t.startsWith('"') || t.startsWith("'")) {
      const q = t[0];
      if (t.length < 2 || !t.endsWith(q)) throw new Error(t);
      const inner = t.slice(1, -1);
      if (inner.includes('"') || inner.includes("'")) throw new Error(t);
      return inner;
    }
    if (t.includes('"') || t.includes("'")) throw new Error(t);
    return t;
  };
  const addSpec = (spec, plain) => {
    const clean = unquote(spec), parts = clean.split("/");
    if (parts.length > 2) throw new Error(clean);
    const port = plain ? parts[0].replace(/^:/, "") : parts[0];
    add(port, parts.length === 2 ? parts[1].trim().toLowerCase() : undefined);
  };
  const src = String(text || "").replace(/#.*$/gm, "");
  if (/=\s*\[/.test(src) || /^\s*\[ports(?:\.proto)?\]\s*$/m.test(src)) { // TOML config
    const bodies = new Map();
    let name = null;
    for (const line of src.split(/\r?\n/)) {
      if (/^\s*\[\[/.test(line)) throw new Error(line.trim());
      const h = /^\s*\[([^\]]+)\]\s*$/.exec(line);
      if (h) {
        name = h[1].split(".").map((s) => s.trim().replace(/^(['"])(.*)\1$/, "$2")).join(".");
        if (!bodies.has(name)) bodies.set(name, []);
        continue;
      }
      if (name !== null) bodies.get(name).push(line);
    }
    const portsBody = (bodies.get("ports") || []).join("\n");
    const allowMatches = [...portsBody.matchAll(/^[\t ]*allow[\t ]*=[\t ]*\[([^\]]*)\]/gm)];
    if ((portsBody.match(/^[\t ]*allow[\t ]*=/gm) || []).length !== allowMatches.length) throw new Error("allow");
    for (const m of allowMatches) {
      for (const item of m[1].match(/\{[^{}]*\}|"(?:[^"\\]|\\.)*"|'[^']*'|[^,\s]+/g) || []) {
        if (item.startsWith("{")) {
          const port = /(?:^|[\s,{])port[\t ]*=[\t ]*("[^"]*"|'[^']*'|[^,\s}]+)/.exec(item);
          const proto = /(?:^|[\s,{])proto[\t ]*=[\t ]*("[^"]*"|'[^']*'|[^,\s}]+)/.exec(item);
          if (!port) throw new Error(item);
          add(unquote(port[1]), proto ? unquote(proto[1]).toLowerCase() : undefined);
        } else addSpec(item, false);
      }
    }
    const protoBody = (bodies.get("ports.proto") || []).join("\n");
    const protoEntries = [...protoBody.matchAll(/^[\t ]*([A-Za-z0-9_-]+)[\t ]*=[\t ]*\[([^\]]*)\]/gm)];
    if ((protoBody.match(/^[\t ]*[A-Za-z0-9_-]+[\t ]*=/gm) || []).length !== protoEntries.length) throw new Error("ports proto");
    for (const m of protoEntries) {
      const proto = m[1].toLowerCase();
      for (const p of m[2].split(/[\s,]+/)) if (p) add(unquote(p), proto);
    }
    return allow;
  }
  for (const item of src.split(/[\s,;]+/)) {
    if (!item) continue;
    addSpec(item, true);
  }
  return allow;
}

function splitAddress(local) {
  const m = /^(?:\[([^\]]*)\]|(.*?))(?:%[^:\]]+)?:(\d+)$/.exec(local);
  if (!m || Number(m[3]) > 65535) return null;
  return { host: (m[1] ?? m[2]).split("%")[0], port: Number(m[3]) };
}

function ipv6Groups(h) {
  if (!h.includes(":")) return null;
  const halves = h.split("::");
  if (halves.length > 2) return null;
  const parsePart = (s) => {
    if (!s) return [];
    const out = [], parts = s.split(":");
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p.includes(".")) {
        if (i !== parts.length - 1 || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(p)) return null;
        const o = p.split(".").map(Number);
        if (o.some((n, k) => n > 255 || !/^(0|[1-9]\d{0,2})$/.test(p.split(".")[k]))) return null;
        out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const head = parsePart(halves[0]), tail = halves.length === 2 ? parsePart(halves[1]) : [];
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  return [...head, ...Array(missing).fill(0), ...tail];
}

export function isLocal(host) {
  const h = String(host || "").trim().toLowerCase();
  if (h === "localhost") return true;
  const g = ipv6Groups(h);
  if (g) {
    if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return true;
    return g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff && (g[6] >> 8) === 127;
  }
  const o = h.split(".");
  if (o.length !== 4 || !o.every((s) => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255)) return false;
  return Number(o[0]) === 127;
}

export function parseSs(text) {
  const out = { listeners: [], unread: [], recognised: false, netstat: false, other: false };
  for (const raw of rows(text)) {
    const line = raw.trim();
    if (/^(?:Netid\s+State|State\s+Recv-Q)/i.test(line)) { out.recognised = true; continue; }
    let parts = line.split(/\s+/);
    if (/^(?:LISTEN|UNCONN)$/.test(parts[0])) parts = [parts[0] === "LISTEN" ? "tcp" : "udp", ...parts]; // ss without the Netid column
    if (/^(?:ESTAB|TIME-WAIT|CLOSE|CLOSE-WAIT|CLOSING|FIN-WAIT-\d|SYN-SENT|SYN-RECV|NEW-SYN-RECV|NEW_SYN_RECV|LAST-ACK)$/.test(parts[0])) { out.other = true; continue; }
    const kind = /^(tcp|udp)/i.exec(parts[0]);
    if (!kind) continue;
    if (/^\d+$/.test(parts[1] || "")) { out.netstat = true; continue; }
    out.recognised = true;
    const proto = kind[1].toLowerCase();
    if (parts[1] !== (proto === "tcp" ? "LISTEN" : "UNCONN")) { out.other = true; continue; }
    const at = splitAddress(parts[4] || "");
    if (!at) { out.unread.push(line); continue; }
    const program = /\(\("([^"]+)"/.exec(line);
    out.listeners.push({ proto, ...at, program: program ? program[1] : "" });
  }
  return out;
}

export function checkPorts(text, allowText = "") {
  if (blank(text)) return nothing("ports", PORTS_HELP);
  let allow;
  try { allow = parseAllowlist(allowText); } catch (e) {
    return result("ports", "unknown", `Shieldwall can’t read “${e.message}” in your list of expected ports.`, "List each port by itself, like 22/tcp, 443. Ranges and service names don’t work here.");
  }
  const { listeners, unread, recognised, netstat, other } = parseSs(text);
  if (netstat && !recognised) return result("ports", "unknown", "That looks like netstat output, which Shieldwall can’t read.", PORTS_HELP);
  if (!recognised) return result("ports", "unknown", "That doesn’t look like the output of ss.", PORTS_HELP);

  if (other && !listeners.length && !unread.length) return result("ports", "unknown", "That shows connections, not the ports that are listening.", PORTS_HELP);

  // One entry per port, with the addresses that others can reach kept apart from this-machine-only ones.
  const seen = new Map();
  for (const l of listeners) {
    const local = isLocal(l.host), key = `${l.proto} ${l.port} ${local}`;
    const item = seen.get(key) || { proto: l.proto, port: l.port, local, hosts: [], program: "" };
    if (!item.hosts.includes(l.host)) item.hosts.push(l.host);
    item.program ||= l.program;
    seen.set(key, item);
  }
  const all = [...seen.values()], open = all.filter((i) => !i.local);
  const expected = (i) => allow.any.has(i.port) || allow[i.proto].has(i.port);
  const surprise = open.filter((i) => !expected(i));
  const order = (i) => (i.local ? 2 : expected(i) ? 1 : 0);
  const evidence = [...all].sort((a, b) => order(a) - order(b)).map((i) =>
    `${i.proto} ${i.port}  ${i.program || "unknown program"}  on ${i.hosts.join(", ")}  ${i.local ? "(this machine only)" : expected(i) ? "(expected)" : "(not on your list)"}`);
  if (unread.length) evidence.push(...unread.map((l) => `couldn’t read: ${l}`));

  if (surprise.length) {
    const names = surprise.slice(0, 4).map((i) => (i.program ? `${i.port} (${i.program})` : String(i.port))).join(", ") + (surprise.length > 4 ? ` and ${surprise.length - 4} more` : "");
    const found = allow.size
      ? `${plural(surprise.length, "open port isn’t", "open ports aren’t")} on your list: ${names}.`
      : `${plural(open.length, "port is", "ports are")} open to the network: ${names}. You didn’t list any expected ports, so every one is flagged.`;
    return result("ports", "broken", found, "Stop what you don’t need, or make it listen on 127.0.0.1 so only this machine can reach it. If a port is meant to be open, add it to your list.", evidence);
  }
  if (unread.length) return result("ports", "unknown", `Shieldwall couldn’t read ${plural(unread.length, "line")} of that.`, "Run it with the n, sudo ss -tulpn, so ports show as numbers.", evidence);
  if (!open.length) return result("ports", "intact", all.length ? "Nothing is open to the network. What’s running listens on this machine only." : "Nothing is listening.", "Nothing to do here.", evidence);
  return result("ports", "intact", open.length === 1 ? "The one open port is on your list." : open.length === 2 ? "Both open ports are on your list." : `All ${open.length} open ports are on your list.`, "Check again after you install something new.", evidence);
}

// ---------- SSH logins ----------
const SSH_HELP = "Run sudo journalctl -u ssh -u sshd --no-pager -n 200 and paste that, or the end of /var/log/auth.log.";

const SSH_PREFIX = /^(?:[^\[\]]*?\s)?sshd(?:-\w+)?\[\d+\]:\s*/;
const REPEATED_MSG = /^message repeated (\d+) times: \[/;
const MAX_REPEAT = 1000;

const FAILED_HEAD = /\bFailed \S+ for /i, ACCEPTED_HEAD = /\bAccepted \S+ for /i;
const INVALID_HEAD = /\bInvalid user /i, PAM_HEAD = /\(sshd:auth\): authentication failure;/i;
const FROM_PORT = /\bfrom (\S+) port \d+/gi, FROM_ADDR = /\bfrom (\S+)/gi, RHOST = /\brhost=(\S+)/gi;

function lastMatch(line, re) {
  let last = null;
  for (const m of line.matchAll(re)) last = m;
  return last;
}

function authHit(line) {
  let last = lastMatch(line, FROM_PORT);
  if (last) {
    let head = FAILED_HEAD.exec(line);
    if (head && head.index + head[0].length <= last.index) return { kind: "failed", addr: last[1] };
    head = ACCEPTED_HEAD.exec(line);
    if (head && head.index + head[0].length <= last.index) return { kind: "accepted", addr: last[1] };
  }
  last = lastMatch(line, FROM_ADDR);
  if (last) {
    const head = INVALID_HEAD.exec(line);
    if (head && head.index + head[0].length <= last.index) return { kind: "invalid", addr: last[1] };
  }
  last = lastMatch(line, RHOST);
  if (last) {
    const head = PAM_HEAD.exec(line);
    if (head && head.index + head[0].length <= last.index) return { kind: "pam", addr: last[1] };
  }
  return null;
}

export function readSshLog(text) {
  const good = [], tries = new Map();
  let recognised = false;
  rows(text).forEach((raw) => {
    const line = raw.trim();
    if (/\bsshd(?:-\w+)?\[\d+\]:|-- No entries --/.test(line)) recognised = true;
    const hit = authHit(line);
    if (!hit) return;
    const prefix = SSH_PREFIX.exec(line);
    const repeat = REPEATED_MSG.exec(line.slice(prefix ? prefix[0].length : 0));
    const times = repeat ? Math.min(Number(repeat[1]), MAX_REPEAT) : 1;
    recognised = true;
    const from = hit.addr.replace(/:+$/, "");
    const accepted = hit.kind === "accepted", failed = hit.kind === "failed";
    if (accepted) { for (let i = 0; i < times; i++) good.push(from); return; }
    const pid = /\bsshd(?:-\w+)?\[(\d+)\]/.exec(line);
    const key = `${pid ? pid[1] : ""} ${from}`;
    const t = tries.get(key) || { from, failed: 0, hinted: 0, invalid: 0, pam: 0 };
    if (failed) t.failed += times;
    else if (hit.kind === "invalid") t.invalid += times;
    else t.pam += times;
    tries.set(key, t);
  });
  const bad = [];
  for (const t of tries.values()) {
    const n = t.failed || Math.max(t.invalid, t.pam);
    for (let i = 0; i < n; i++) bad.push(t.from);
  }
  return { good, bad, recognised };
}

function bySource(list) {
  const count = new Map();
  for (const a of list) count.set(a, (count.get(a) || 0) + 1);
  const sorted = [...count].sort((a, b) => b[1] - a[1]);
  const lines = sorted.slice(0, 5).map(([a, n]) => `  ${n} from ${a}`);
  if (sorted.length > 5) lines.push(`  and ${plural(sorted.length - 5, "more address", "more addresses")}`);
  return lines;
}

export function checkSsh(text) {
  if (blank(text)) return nothing("ssh", SSH_HELP);
  const { good, bad, recognised } = readSshLog(text);
  if (!good.length && !bad.length && /not seeing messages from other users/i.test(text)) return result("ssh", "unknown", "Your account isn’t allowed to read the SSH log.", "Run the command again with sudo in front.");
  if (!recognised) return result("ssh", "unknown", "Shieldwall didn’t find any SSH log lines in that.", SSH_HELP);
  const evidence = [`failed logins: ${bad.length}`, ...bySource(bad), `successful logins: ${good.length}`, ...bySource(good)];
  if (bad.length >= SSH_BROKEN_AT) return result("ssh", "broken", `${bad.length} failed logins in what you pasted.`, "Turn off password logins (PasswordAuthentication no) once your key works, and let fail2ban or sshguard block repeat offenders. If you can, keep SSH behind a VPN.", evidence);
  if (bad.length) return result("ssh", "scored", `${plural(bad.length, "failed login")} in what you pasted.`, "Check whether you know the addresses. Logging in with keys only makes guessing pointless.", evidence);
  return result("ssh", "intact", "No failed logins in what you pasted.", good.length ? "Make sure you know the addresses that got in." : "Nothing to do here.", evidence);
}

// ---------- updates ----------
const UPDATES_HELP = "Paste the output of the update command for your system. If checkupdates printed nothing at all, you’re up to date.";
const RPM_NAME = /^\S+\.(?:x86_64|aarch64|noarch|i[3-6]86|armv7hl|ppc64le|s390x)$/;

export function pendingUpdates(text) {
  const lines = rows(text).map((l) => l.trim()).filter(Boolean);
  const first = (l) => l.split(/\s+/)[0];
  if (lines.some((l) => /^Listing\b|\[upgradable from/.test(l))) {
    return { tool: "apt", names: lines.filter((l) => /^\S+\/\S+\s/.test(l) && !/^(?:WARNING|[EWN]:)/.test(l)).map((l) => first(l).split("/")[0]) };
  }
  if (lines.some((l) => RPM_NAME.test(first(l)) || /^Last metadata expiration check|^Repositories loaded/i.test(l))) {
    const end = lines.findIndex((l) => /^Obsoleting/i.test(l)); // what follows only repeats packages
    return { tool: "dnf", names: (end < 0 ? lines : lines.slice(0, end)).map(first).filter((n) => RPM_NAME.test(n)) };
  }
  if (lines.some((l) => /^\S+\s+\S+\s+->\s+\S+/.test(l))) {
    return { tool: "pacman", names: lines.filter((l) => /\s->\s/.test(l)).map(first) };
  }
  return null;
}

export function checkUpdates(text) {
  if (blank(text)) return nothing("updates", UPDATES_HELP);
  const found = pendingUpdates(text);
  if (!found || (!found.names.length && /^\s*(?:Error|Failed)\b/im.test(text))) return result("updates", "unknown", "That doesn’t look like a list from apt, dnf or checkupdates.", UPDATES_HELP);
  const { tool, names } = found;
  if (!names.length) return result("updates", "intact", "Nothing is waiting to be installed.", "Turn on automatic security updates if you haven’t.", [`0 waiting (${tool})`]);
  const how = { apt: "sudo apt upgrade", dnf: "sudo dnf upgrade", pacman: "sudo pacman -Syu" }[tool];
  const evidence = [`${names.length} waiting (${tool})`, ...names.slice(0, 8).map((n) => `  ${n}`)];
  if (names.length > 8) evidence.push(`  and ${names.length - 8} more`);
  return result("updates", "scored", `${plural(names.length, "update is", "updates are")} waiting to be installed.`, `Run ${how}. Restart the server if the kernel changed.`, evidence);
}

// ---------- leaked secrets ----------
const KNOWN = [
  ["private key", /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/],
  ["AWS access key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["GitHub token", /\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{50,}/],
  ["GitLab token", /\bglpat-[A-Za-z0-9_-]{20,}/],
  ["Slack token", /\bxox[baprs]-[0-9A-Za-z-]{10,}/],
  ["Stripe live key", /\b[rs]k_live_[A-Za-z0-9]{16,}/],
  ["Google API key", /\bAIza[A-Za-z0-9_-]{35}/],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}/],
  ["AI service key", /\bsk-[A-Za-z0-9_-]{20,}/],
];
const SETTING = /\b([A-Za-z_][\w.-]{0,80})["']?\s{0,8}(?:=>|:=|[:=])\s{0,8}/g;
const SECRET_NAME = /(?:api[_-]?key|secret|secret[_-]?key(?:[_-]?base)?|passwd|password|passphrase|[._-]pass|[._-]pwd|token|(?:access|auth|private|encryption)[_-]?key)$/i;
const URL_LOGIN = /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@\/"']{0,64}:([^\s@\/"']{3,200})@/gi;

// True when a value points at a secret kept somewhere else, or is plainly a blank to fill in.
function standIn(value, quoted) {
  return /\$\{|\$\(|\{\{|^\$[A-Z_][A-Z0-9_]*$|^<.*>$|^\*+$|^[xX]+$|^!(?:vault|Ref|Sub|GetAtt|secret|env)\b|^[Yy]our[-_ ]/.test(value)
    || /^(?:process\.env|os\.environ|env\.|var\.|secrets\.|vault:|ENC\[|arn:|file:)/.test(value)
    || /^(?:~|\.{1,2})\/|^\/(?:run|etc|var|home|opt|usr|mnt|srv|root|tmp|secrets?|app|data|config)\//.test(value)
    || (!quoted && /^[A-Za-z_][\w.]*\([^)]*\)?$|^(?:required|optional|disabled|undefined)$/i.test(value));
}

function writtenOut(line) {
  for (const m of line.matchAll(URL_LOGIN)) if (!standIn(m[1], true)) return "password in a web address";
  for (const m of line.matchAll(SETTING)) {
    if (!SECRET_NAME.test(m[1])) continue;
    const rest = line.slice(m.index + m[0].length), q = /^["']/.exec(rest);
    let value;
    if (q) { const end = rest.indexOf(q[0], 1); value = end < 0 ? rest.slice(1) : rest.slice(1, end); }
    else value = (/^\S+/.exec(rest) || [""])[0].replace(/[,;}\]]+$/, "");
    if (value.length >= 8 && !standIn(value, Boolean(q))) return "password, key or token written out";
  }
  return null;
}

// Says what kind of secret is on which line. It never returns the secret itself.
export function scanSecrets(text) {
  const hits = [];
  rows(text).forEach((line, i) => {
    const known = KNOWN.find(([, re]) => re.test(line));
    const kind = known ? known[0] : writtenOut(line);
    if (kind) hits.push({ line: i + 1, kind });
  });
  return hits;
}

export function checkSecrets(text) {
  if (blank(text)) return nothing("secrets", "Paste a config file, a compose file or a .env to look for keys in it.");
  const hits = scanSecrets(text);
  if (!hits.length) return result("secrets", "intact", "Nothing in there looks like a password or a key.", "Shieldwall knows the common formats, so give the file a read yourself too.");
  const evidence = hits.slice(0, 50).map((h) => `line ${h.line}: ${h.kind}`);
  if (hits.length > 50) evidence.push(`and ${hits.length - 50} more`);
  return result("secrets", "broken", `${plural(hits.length, "line holds", "lines hold")} what looks like a password or key.`, "If the file was ever shared or committed, replace each one with a new key, since old copies stay in the git history. Then load them from the environment or a secret store.", evidence);
}

export function buildReport(input = {}) {
  const checks = [
    checkFirewall(input.firewall),
    checkPorts(input.ports, input.allow),
    checkSsh(input.ssh),
    checkUpdates(input.updates),
    checkSecrets(input.secrets),
  ];
  return { score: score(checks.map((c) => c.status)), plates: checks };
}
