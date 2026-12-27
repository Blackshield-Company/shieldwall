// Copies the static site into web/dist. No dependencies, no bundler.
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
rmSync(dist, { recursive: true, force: true });
mkdirSync(dist);
for (const p of ["index.html", "style.css", "_headers", "src", "img", "fonts"]) cpSync(join(here, p), join(dist, p), { recursive: true });
rmSync(join(dist, "img", "LICENSE.md")); // about the repository, not part of the page
console.log(`built ${dist}`);
