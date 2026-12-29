import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { AREAS, buildReport, isLocal, parseAllowlist, readSshLog, score } from "../src/rules.js";
import { SAMPLE } from "../src/sample.js";
import { CASES } from "./cases.mjs";

for (const [area, name, input, want] of CASES) {
  test(`${area}: ${name}`, () => {
    assert.equal(buildReport(input).plates[AREAS.indexOf(area)].status, want);
  });
}

test("score", () => {
  assert.equal(score(["intact", "intact", "intact", "intact", "intact"]), 100);
  assert.equal(score(["intact", "scored", "broken", "unknown", "intact"]), 50);
  assert.equal(buildReport(SAMPLE).score, 30);
});

test("isLocal matches loopback forms", () => {
  for (const h of ["127.0.0.1", "127.255.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::FFFF:7F00:1"]) {
    assert.equal(isLocal(h), true, h);
  }
  for (const h of ["0.0.0.0", "::", "*", "172.17.0.1", "fe80::1", "::ffff:172.17.0.1", "127.1", "127.0.0.999"]) {
    assert.equal(isLocal(h), false, h);
  }
});

test("parseAllowlist rejects malformed proto and quoted junk", () => {
  for (const bad of ["22/", "22/tcp/extra", '2"2', '"22', "0.0.0.0/udp"]) {
    assert.throws(() => parseAllowlist(bad), undefined, bad);
  }
  const a = parseAllowlist('  "22/tcp" , 53/udp ');
  assert.equal(a.tcp.has(22), true);
  assert.equal(a.udp.has(53), true);
  assert.equal(a.any.size, 0);
});

test("ssh repeat counts are anchored and bounded", () => {
  const injected = readSshLog("Dec 01 03:12:01 h sshd[1]: Failed password for invalid user message repeated 999 times: [ x from 203.0.113.9 port 1 ssh2");
  assert.equal(injected.bad.length, 1);
  const huge = readSshLog("Dec 01 03:12:01 h sshd[1]: message repeated " + "9".repeat(5000) + " times: [ Failed password for root from 203.0.113.9 port 1 ssh2 ]");
  assert.equal(huge.bad.length, 1000);
  const many = readSshLog("Dec 01 03:12:01 h sshd[1]: message repeated 5000 times: [ Failed password for root from 203.0.113.9 port 1 ssh2 ]");
  assert.equal(many.bad.length, 1000);
});

test("nothing pasted is never a pass", () => {
  for (const p of buildReport({}).plates) assert.deepEqual([p.status, p.blank], ["unknown", true]);
});

test("a secret never shows up in the report", () => {
  const secrets = ["DB_PASSWORD=hunter2hunter2", "u: postgres://app:hunter2hunter2@db/app", "k: AKIAIOSFODNN7EXAMPLE"].join("\n");
  const p = buildReport({ secrets }).plates[4];
  assert.deepEqual(p.evidence.map((e) => e.split(":")[0]), ["line 1", "line 2", "line 3"]);
  assert.doesNotMatch(JSON.stringify(p), /hunter2|AKIA/);
});

test("a very long paste stays quick", () => {
  const started = Date.now();
  for (const s of ["a".repeat(1e6), "chain x {".repeat(4e4), "Failed password for ".repeat(3e4)]) buildReport({ firewall: s, ports: s, ssh: s, updates: s, secrets: s });
  assert.ok(Date.now() - started < 5000);
});

test("the page has no network code and keeps its promise", async () => {
  const read = (f) => readFile(new URL(f, import.meta.url), "utf8");
  assert.match(await read("../index.html"), /Nothing you paste leaves your browser/);
  for (const f of ["../index.html", "../_headers"]) assert.match(await read(f), /default-src 'none'.*connect-src 'none'/);
  for (const f of ["../src/app.js", "../src/rules.js", "../src/sample.js"]) {
    assert.doesNotMatch(await read(f), /\bfetch\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|innerHTML/);
  }
});
