import { buildReport } from "./rules.js";
import { SAMPLE } from "./sample.js";

const $ = (id) => document.getElementById(id);
const form = $("audit"), out = $("result"), empty = $("empty");
const NAMES = { firewall: "Firewall", ports: "Open ports", ssh: "SSH logins", updates: "Updates", secrets: "Leaked secrets" };
const WORDS = { broken: "Fix this", scored: "Tighten this", unknown: "Not checked", intact: "Solid" };
const ORDER = ["broken", "scored", "unknown", "intact"];

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text; // pasted text is only ever shown as text
  return n;
}

const things = (n) => (n === 1 ? "one thing" : `${n} things`);

// The headline, and one line with everything the headline leaves out.
function sumUp(count) {
  const rest = [];
  let head;
  if (count.broken) head = `Fix ${things(count.broken)} first`;
  if (count.scored) head ? rest.push(`${count.scored} to tighten`) : (head = `Tighten ${things(count.scored)}`);
  if (count.unread) head ? rest.push(`${count.unread} we couldn’t read`) : (head = "Some of that couldn’t be read");
  if (count.intact) head ? rest.push(`${count.intact} solid`) : (head = count.intact === 5 ? "The wall is holding" : "What you pasted looks solid");
  if (count.blank) rest.push(`${count.blank} not checked`);
  return [head, rest.length ? `The rest: ${rest.join(", ")}.` : ""];
}

function render(report) {
  const count = Object.fromEntries(ORDER.map((s) => [s, report.plates.filter((p) => p.status === s).length]));
  count.blank = report.plates.filter((p) => p.blank).length;
  count.unread = count.unknown - count.blank;
  [$("verdict").textContent, $("tally").textContent] = sumUp(count);
  $("score").textContent = String(report.score);
  const plates = [...report.plates].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  $("plates").replaceChildren(...plates.map((p) => {
    const li = el("li", p.status), img = el("img"), body = el("div"), h = el("h3", null, NAMES[p.area]);
    img.src = `img/shield-${p.status}.svg`;
    img.alt = "";
    h.append(" ", el("span", null, p.status === "unknown" && !p.blank ? "Couldn’t tell" : WORDS[p.status]));
    body.append(h, el("p", "found", p.found), el("p", null, p.advice));
    li.append(img, body);
    if (p.evidence.length) li.append(el("pre", null, p.evidence.join("\n")));
    return li;
  }));
  out.hidden = false;
  $("verdict").focus({ preventScroll: true });
  out.scrollIntoView();
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const input = Object.fromEntries(new FormData(form).entries());
  const pasted = Object.keys(NAMES).some((k) => input[k].trim());
  empty.textContent = pasted ? "" : "Paste the output of at least one command first.";
  if (pasted) render(buildReport(input));
  else out.hidden = true;
});
form.addEventListener("reset", () => { out.hidden = true; empty.textContent = ""; });

function sample() {
  for (const [k, v] of Object.entries(SAMPLE)) form.elements[k].value = v;
  form.requestSubmit();
}
$("sample").addEventListener("click", sample);
$("again").addEventListener("click", (e) => {
  e.preventDefault();
  form.scrollIntoView();
  $("firewall").focus({ preventScroll: true });
});

// A Copy button beside each command.
for (const code of document.querySelectorAll(".cmds code")) {
  const box = el("div", "cmd"), b = el("button", "copy", "Copy");
  b.type = "button";
  b.setAttribute("aria-label", `Copy ${code.textContent}`);
  code.replaceWith(box);
  box.append(code, b);
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(code.textContent); b.textContent = "Copied"; } catch { getSelection().selectAllChildren(code); b.textContent = "Selected"; }
    setTimeout(() => { b.textContent = "Copy"; }, 1800);
  });
}

// The knight breathes for a few seconds, then rests. A press raises the shield once.
const knight = $("knight"), calm = matchMedia("(prefers-reduced-motion: reduce)");
const MOVES = { idle: ["img/idle.webp", 8, 220], guard: ["img/guard.webp", 10, 150] };
let timer = 0;
function face(move, n) {
  const [file, frames] = MOVES[move];
  knight.style.backgroundImage = `url(${file})`;
  knight.style.backgroundSize = `${frames * 100}% 100%`;
  knight.style.backgroundPosition = `${(n / (frames - 1)) * 100}% 0`;
}
function rest() { clearInterval(timer); face("idle", 0); }
function play(move, frames, then) {
  clearInterval(timer);
  let n = 0;
  timer = setInterval(() => {
    if (++n >= frames) { rest(); then?.(); } else face(move, n % MOVES[move][1]);
  }, MOVES[move][2]);
}
const breathe = () => { if (!calm.matches && !document.hidden) play("idle", 16); };
knight.addEventListener("click", async () => {
  const strip = new Image();
  strip.src = MOVES.guard[0];
  try { await strip.decode(); } catch { return; }
  if (calm.matches) { clearInterval(timer); face("guard", 5); timer = setInterval(rest, 1500); } else play("guard", 10, breathe);
});
document.addEventListener("visibilitychange", () => { if (document.hidden) rest(); });
breathe();

// /#sample opens the page with the sample filled in.
if (location.hash === "#sample") sample();
