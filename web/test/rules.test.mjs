import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { AREAS, buildReport, score } from "../src/rules.js";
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
