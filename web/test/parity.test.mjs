// The web page and the Python program should give the same answers.
// parity.py hands each case to the Python program as the output of the command it came from.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { AREAS, buildReport } from "../src/rules.js";
import { SAMPLE } from "../src/sample.js";
import { CASES } from "./cases.mjs";

const skip = spawnSync("python3", ["--version"]).status !== 0 ? "python3 not available" : false;

function askPython(cases) {
  const script = fileURLToPath(new URL("./parity.py", import.meta.url));
  const res = spawnSync("python3", [script], { input: JSON.stringify(cases), encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  return JSON.parse(res.stdout);
}

test("every case gets the right answer from Python", { skip }, () => {
  const answers = askPython(CASES);
  assert.equal(answers.length, CASES.length);
  const wrong = CASES.map(([area, name, , want], i) => ({ area, name, want, got: answers[i] })).filter((c) => c.got !== c.want);
  assert.deepEqual(wrong, []);
});

test("the sample gets the same answers from Python", { skip }, () => {
  const cases = AREAS.map((area) => [area, "sample", SAMPLE]);
  assert.deepEqual(askPython(cases), buildReport(SAMPLE).plates.map((p) => p.status));
});
