import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const webDir = join(here, "..");
const dist = join(webDir, "dist");
const script = join(webDir, "build.mjs");

test("build.mjs produces a clean standalone dist without repo-only files", () => {
  const res = spawnSync(process.execPath, [script], { cwd: webDir, encoding: "utf8", timeout: 30000 });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.signal, null);
  assert.ok(res.stdout.includes("built"));

  for (const rel of [
    "index.html",
    "style.css",
    "_headers",
    "src/app.js",
    "src/rules.js",
    "src/sample.js",
    "fonts/barlow-400.woff2",
    "img/logo.svg",
    "img/idle.webp",
  ]) {
    const p = join(dist, rel);
    assert.ok(existsSync(p), rel);
    assert.ok(statSync(p).isFile(), rel);
  }

  assert.ok(existsSync(join(webDir, "img", "LICENSE.md")));
  for (const rel of ["img/LICENSE.md", "test", "package.json", "build.mjs"]) {
    assert.equal(existsSync(join(dist, rel)), false, rel);
  }

  for (const rel of ["index.html", "style.css", "src/rules.js", "src/app.js"]) {
    assert.equal(readFileSync(join(dist, rel), "utf8"), readFileSync(join(webDir, rel), "utf8"), rel);
  }

  writeFileSync(join(dist, "stale-artifact.txt"), "old", "utf8");
  const again = spawnSync(process.execPath, [script], { cwd: webDir, encoding: "utf8", timeout: 30000 });
  assert.equal(again.status, 0, again.stderr);
  assert.equal(existsSync(join(dist, "stale-artifact.txt")), false);
});
