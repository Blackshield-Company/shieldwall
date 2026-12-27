// The web page and the Python program should agree on a plain, everyday setup.
// The page is stricter about input it can't read, so its own cases live in cases.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildReport } from "../src/rules.js";
import { SAMPLE } from "../src/sample.js";

const repo = fileURLToPath(new URL("../../", import.meta.url));
const skip = spawnSync("python3", ["--version"]).status !== 0 ? "python3 not available" : false;
const SCRIPT = `
import json, sys
from shieldwall.collectors.ports import parse_ss, plate_from_listeners
from shieldwall.collectors.ssh import parse_ssh_log, ssh_plate, dedupe_events
from shieldwall.collectors.updates import parse_apt_upgradable, updates_plate
from shieldwall.config import allowlist_from_config
d = json.load(sys.stdin)
allow = allowlist_from_config({"ports": {"allow": ["22/tcp", "80/tcp", "443/tcp"]}})
print(json.dumps([
  plate_from_listeners(parse_ss(d["ports"]), allow, "ss").status,
  ssh_plate(dedupe_events(parse_ssh_log(d["ssh"])), 20, 10, "pasted log").status,
  updates_plate("apt", parse_apt_upgradable(d["updates"])).status,
]))
`;

test("the sample gets the same answers from Python", { skip }, () => {
  const res = spawnSync("python3", ["-c", SCRIPT], { cwd: repo, input: JSON.stringify(SAMPLE), encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  assert.deepEqual(buildReport(SAMPLE).plates.slice(1, 4).map((p) => p.status), JSON.parse(res.stdout));
});
