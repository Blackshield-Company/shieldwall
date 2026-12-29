import { test } from "node:test";
import assert from "node:assert/strict";
import { SAMPLE } from "../src/sample.js";

const AREA_KEYS = ["firewall", "ports", "ssh", "updates", "secrets"];
let importSeq = 0;

function textNode(data) {
  return { nodeType: 3, data, get textContent() { return this.data; } };
}

class FakeNode {
  constructor(tag = "div") {
    this.tagName = tag.toUpperCase();
    this._children = [];
    this.parentNode = null;
    this.className = "";
    this.hidden = false;
    this.value = "";
    this.src = "";
    this.alt = "";
    this.type = "";
    this.style = {};
    this.attributes = {};
    this.listeners = {};
    this.focusCalls = [];
    this.scrollCalls = 0;
    this.replacedWith = null;
  }

  get children() {
    return this._children.filter((n) => n.nodeType !== 3);
  }

  get textContent() {
    return this._children.map((n) => n.textContent).join("");
  }

  set textContent(value) {
    this.replaceChildren(value == null ? "" : String(value));
  }

  _wrap(node) {
    return typeof node === "string" ? textNode(node) : node;
  }

  append(...nodes) {
    for (const raw of nodes) {
      const node = this._wrap(raw);
      node.parentNode = this;
      this._children.push(node);
    }
  }

  replaceChildren(...nodes) {
    this._children = [];
    this.append(...nodes);
  }

  replaceWith(node) {
    this.replacedWith = node;
    if (this.parentNode) {
      const at = this.parentNode._children.indexOf(this);
      if (at >= 0) {
        this.parentNode._children[at] = node;
        node.parentNode = this.parentNode;
      }
    }
  }

  addEventListener(type, fn) {
    (this.listeners[type] ||= []).push(fn);
  }

  setAttribute(key, value) {
    this.attributes[key] = String(value);
  }

  focus(options) {
    this.focusCalls.push(options);
  }

  scrollIntoView() {
    this.scrollCalls++;
  }

  requestSubmit() {
    const event = { defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of this.listeners.submit || []) fn(event);
  }

  async dispatch(type) {
    const event = { defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of this.listeners[type] || []) await fn(event);
    return event;
  }
}

async function withApp(options, body) {
  const keys = [
    "document",
    "navigator",
    "FormData",
    "Image",
    "location",
    "matchMedia",
    "getSelection",
    "setInterval",
    "clearInterval",
    "setTimeout",
    "clearTimeout",
  ];
  const saved = new Map(keys.map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));

  const ids = {};
  for (const id of ["audit", "result", "empty", "verdict", "tally", "score", "plates", "sample", "again", "knight", ...AREA_KEYS, "allow"]) {
    ids[id] = new FakeNode(id === "audit" ? "form" : "div");
  }
  ids.result.hidden = true;
  const form = ids.audit;
  form.elements = Object.fromEntries([...AREA_KEYS, "allow"].map((k) => [k, ids[k]]));

  const codePairs = (options.codes || []).map((text) => {
    const parent = new FakeNode("p");
    const code = new FakeNode("code");
    code.textContent = text;
    parent.append(code);
    return { parent, code };
  });

  const docListeners = {};
  const fakeDocument = {
    hidden: Boolean(options.hidden),
    getElementById(id) {
      if (!ids[id]) throw new Error(`unexpected element id ${id}`);
      return ids[id];
    },
    createElement(tag) {
      return new FakeNode(tag);
    },
    querySelectorAll(selector) {
      return selector === ".cmds code" ? codePairs.map((p) => p.code) : [];
    },
    addEventListener(type, fn) {
      (docListeners[type] ||= []).push(fn);
    },
  };

  const intervals = new Map();
  const timeouts = new Map();
  let nextTimer = 1;
  const fakeSetInterval = (fn, ms) => {
    const id = nextTimer++;
    intervals.set(id, { fn, ms });
    return id;
  };
  const fakeClearInterval = (id) => intervals.delete(id);
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimer++;
    timeouts.set(id, { fn, ms });
    return id;
  };
  const fakeClearTimeout = (id) => timeouts.delete(id);

  const env = {
    ids,
    form,
    codePairs,
    docListeners,
    copied: [],
    selections: [],
    images: [],
    clipboardFails: false,
    decodeImage: () => Promise.resolve(),
    timeouts,
    activeIntervals: () => [...intervals.values()],
    tick() {
      const active = [...intervals.values()];
      assert.equal(active.length, 1, `expected one active interval, got ${active.length}`);
      active[0].fn();
    },
    flushTimeouts() {
      const pending = [...timeouts.values()];
      timeouts.clear();
      for (const t of pending) t.fn();
    },
    setAreas(values) {
      for (const key of AREA_KEYS) form.elements[key].value = values[key] ?? "";
      form.elements.allow.value = values.allow ?? "";
    },
    setHidden(value) {
      fakeDocument.hidden = Boolean(value);
    },
    async submit() {
      await form.dispatch("submit");
    },
  };

  class FakeFormData {
    constructor(targetForm) {
      this.targetForm = targetForm;
    }
    entries() {
      const pairs = Object.entries(this.targetForm.elements).map(([k, el]) => [k, el.value]);
      return new Map(pairs)[Symbol.iterator]();
    }
  }

  class FakeImage {
    constructor() {
      this.src = "";
      env.images.push(this);
    }
    decode() {
      return env.decodeImage();
    }
  }

  const fakeNavigator = {
    clipboard: {
      async writeText(text) {
        if (env.clipboardFails) throw new Error("clipboard denied");
        env.copied.push(text);
      },
    },
  };
  const fakeLocation = { hash: options.hash || "" };

  const replacements = {
    document: fakeDocument,
    navigator: fakeNavigator,
    FormData: FakeFormData,
    Image: FakeImage,
    location: fakeLocation,
    matchMedia: () => ({ matches: Boolean(options.reducedMotion) }),
    getSelection: () => ({
      selectAllChildren(node) {
        env.selections.push(node);
      },
    }),
    setInterval: fakeSetInterval,
    clearInterval: fakeClearInterval,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
  };

  try {
    for (const [key, value] of Object.entries(replacements)) {
      Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
    }
    const url = new URL(`../src/app.js?test=${++importSeq}`, import.meta.url).href;
    await import(url);
    await body(env);
  } finally {
    for (const [key, desc] of saved) {
      if (desc) Object.defineProperty(globalThis, key, desc);
      else delete globalThis[key];
    }
  }
}

function cardInfo(li) {
  const h = li.children[1].children[0];
  const span = h.children.find((n) => n.nodeType !== 3);
  return {
    status: li.className,
    imgSrc: li.children[0].src,
    heading: h.textContent,
    tag: span.textContent,
    childCount: li.children.length,
    preText: li.children.length === 3 ? li.children[2].textContent : null,
  };
}

test("submit ignores blank and allow-only input, then renders sorted text-safe cards and resets", async () => {
  await withApp({}, async (env) => {
    const { ids, form } = env;
    await env.submit();
    assert.equal(ids.result.hidden, true);
    assert.equal(ids.empty.textContent, "Paste the output of at least one command first.");
    assert.equal(ids.verdict.textContent, "");
    assert.equal(ids.result.scrollCalls, 0);

    env.setAreas({ firewall: "  \n\t " });
    form.elements.allow.value = "22/tcp";
    await env.submit();
    assert.equal(ids.result.hidden, true);
    assert.equal(ids.empty.textContent, "Paste the output of at least one command first.");

    env.setAreas({
      firewall: "Status: active\nDefault: deny (incoming)",
      ports: 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\ntcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("<b>evil</b>",pid=1,fd=3))',
      ssh: "Oct 16 03:12:01 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
      updates: "command not found",
      secrets: "",
      allow: "22/tcp",
    });
    await env.submit();

    assert.equal(ids.result.hidden, false);
    assert.equal(ids.empty.textContent, "");
    assert.equal(ids.verdict.textContent, "Fix one thing first");
    assert.equal(ids.tally.textContent, "The rest: 1 to tighten, 1 we couldn’t read, 1 solid, 1 not checked.");
    assert.equal(ids.score.textContent, "30");
    assert.deepEqual(ids.verdict.focusCalls, [{ preventScroll: true }]);
    assert.equal(ids.result.scrollCalls, 1);

    const cards = ids.plates.children.map(cardInfo);
    assert.deepEqual(cards.map((c) => c.status), ["broken", "scored", "unknown", "unknown", "intact"]);
    assert.deepEqual(cards.map((c) => c.heading), [
      "Open ports Fix this",
      "SSH logins Tighten this",
      "Updates Couldn’t tell",
      "Leaked secrets Not checked",
      "Firewall Solid",
    ]);
    assert.deepEqual(cards.map((c) => c.imgSrc), [
      "img/shield-broken.svg",
      "img/shield-scored.svg",
      "img/shield-unknown.svg",
      "img/shield-unknown.svg",
      "img/shield-intact.svg",
    ]);
    assert.deepEqual(cards.map((c) => c.childCount), [3, 3, 2, 2, 3]);
    assert.ok(cards[0].preText.includes("<b>evil</b>"));

    const resetEvent = await form.dispatch("reset");
    assert.equal(resetEvent.defaultPrevented, false);
    assert.equal(ids.result.hidden, true);
    assert.equal(ids.empty.textContent, "");
  });
});

test("sumUp headline and tally variants across status combinations", async () => {
  await withApp({}, async (env) => {
    const { ids } = env;

    env.setAreas({
      firewall: "Status: active\nDefault: deny (incoming)",
      ports: "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port",
      ssh: "-- No entries --",
      updates: "Listing... Done",
      secrets: "APP_ENV=production",
    });
    await env.submit();
    assert.equal(ids.verdict.textContent, "The wall is holding");
    assert.equal(ids.tally.textContent, "");
    assert.equal(ids.score.textContent, "100");

    env.setAreas({
      firewall: "Status: active\nDefault: allow (incoming)",
      updates: "Listing...\nbash/stable 1 amd64",
      ports: "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port",
      ssh: "-- No entries --",
      secrets: "APP_ENV=production",
    });
    await env.submit();
    assert.equal(ids.verdict.textContent, "Tighten 2 things");
    assert.equal(ids.tally.textContent, "The rest: 3 solid.");
    assert.equal(ids.score.textContent, "80");

    env.setAreas({ updates: "command not found" });
    await env.submit();
    assert.equal(ids.verdict.textContent, "Some of that couldn’t be read");
    assert.equal(ids.tally.textContent, "The rest: 4 not checked.");
    assert.equal(ids.score.textContent, "0");

    env.setAreas({ ssh: "-- No entries --" });
    await env.submit();
    assert.equal(ids.verdict.textContent, "What you pasted looks solid");
    assert.equal(ids.tally.textContent, "The rest: 4 not checked.");
    assert.equal(ids.score.textContent, "20");

    env.setAreas({ updates: "Listing...\nbash/stable 1 amd64" });
    await env.submit();
    assert.equal(ids.verdict.textContent, "Tighten one thing");
    assert.equal(ids.tally.textContent, "The rest: 4 not checked.");
  });
});

test("#sample hash auto-loads sample, sample and again controls work", async () => {
  await withApp({ hash: "#sample" }, async (env) => {
    const { ids, form } = env;
    assert.equal(ids.result.hidden, false);
    for (const [key, value] of Object.entries(SAMPLE)) {
      assert.equal(form.elements[key].value, value, key);
    }
    assert.equal(ids.verdict.textContent, "Fix 2 things first");
    assert.equal(ids.tally.textContent, "The rest: 3 to tighten.");
    assert.equal(ids.score.textContent, "30");
    assert.deepEqual(ids.plates.children.map((li) => li.className), ["broken", "broken", "scored", "scored", "scored"]);

    const againEvent = await ids.again.dispatch("click");
    assert.equal(againEvent.defaultPrevented, true);
    assert.equal(form.scrollCalls, 1);
    assert.deepEqual(ids.firewall.focusCalls, [{ preventScroll: true }]);

    form.elements.ports.value = "";
    await ids.sample.dispatch("click");
    assert.equal(form.elements.ports.value, SAMPLE.ports);
    assert.equal(ids.score.textContent, "30");
  });
});

test("copy buttons handle clipboard success, fallback selection and timer reset", async () => {
  const cmd1 = "sudo ss -tulpn";
  const cmd2 = "sudo ufw status verbose";
  await withApp({ codes: [cmd1, cmd2] }, async (env) => {
    for (let i = 0; i < 2; i++) {
      const { parent, code } = env.codePairs[i];
      const box = code.replacedWith;
      assert.ok(box);
      assert.equal(box.className, "cmd");
      assert.equal(parent.children[0], box);
      assert.equal(box.children.length, 2);
      assert.equal(box.children[0], code);
      const button = box.children[1];
      assert.equal(button.className, "copy");
      assert.equal(button.type, "button");
      assert.equal(button.textContent, "Copy");
      assert.equal(button.attributes["aria-label"], `Copy ${i === 0 ? cmd1 : cmd2}`);
    }

    const btn1 = env.codePairs[0].code.replacedWith.children[1];
    const btn2 = env.codePairs[1].code.replacedWith.children[1];

    await btn1.dispatch("click");
    assert.deepEqual(env.copied, [cmd1]);
    assert.equal(btn1.textContent, "Copied");
    assert.equal(env.timeouts.size, 1);
    assert.equal([...env.timeouts.values()][0].ms, 1800);
    env.flushTimeouts();
    assert.equal(btn1.textContent, "Copy");
    assert.equal(env.timeouts.size, 0);

    env.clipboardFails = true;
    await btn2.dispatch("click");
    assert.deepEqual(env.copied, [cmd1]);
    assert.equal(env.selections.length, 1);
    assert.equal(env.selections[0], env.codePairs[1].code);
    assert.equal(btn2.textContent, "Selected");
    env.flushTimeouts();
    assert.equal(btn2.textContent, "Copy");
  });
});

test("knight idle breathing, guard completion and visibility rest", async () => {
  await withApp({}, async (env) => {
    const knight = env.ids.knight;
    assert.equal(env.activeIntervals().length, 1);
    assert.equal(env.activeIntervals()[0].ms, 220);

    env.tick();
    assert.equal(knight.style.backgroundImage, "url(img/idle.webp)");
    assert.equal(knight.style.backgroundSize, "800% 100%");
    assert.equal(knight.style.backgroundPosition, `${(1 / 7) * 100}% 0`);

    for (let i = 0; i < 14; i++) env.tick();
    assert.equal(knight.style.backgroundPosition, "100% 0");
    env.tick();
    assert.equal(env.activeIntervals().length, 0);
    assert.equal(knight.style.backgroundPosition, "0% 0");

    await knight.dispatch("click");
    assert.equal(env.images.at(-1).src, "img/guard.webp");
    assert.equal(env.activeIntervals().length, 1);
    assert.equal(env.activeIntervals()[0].ms, 150);
    env.tick();
    assert.equal(knight.style.backgroundImage, "url(img/guard.webp)");
    assert.equal(knight.style.backgroundSize, "1000% 100%");
    for (let i = 0; i < 9; i++) env.tick();
    assert.equal(env.activeIntervals().length, 1);
    assert.equal(env.activeIntervals()[0].ms, 220);

    env.docListeners.visibilitychange.forEach((fn) => fn());
    assert.equal(env.activeIntervals().length, 1);
    env.setHidden(true);
    env.docListeners.visibilitychange.forEach((fn) => fn());
    assert.equal(env.activeIntervals().length, 0);
    assert.equal(knight.style.backgroundImage, "url(img/idle.webp)");
    assert.equal(knight.style.backgroundPosition, "0% 0");
  });
});

test("knight skips breathing when document is hidden at load", async () => {
  await withApp({ hidden: true }, async (env) => {
    assert.equal(env.activeIntervals().length, 0);
    assert.equal(env.ids.knight.style.backgroundImage, undefined);
  });
});

test("knight decode rejection keeps current frame and timer", async () => {
  await withApp({}, async (env) => {
    const knight = env.ids.knight;
    env.tick();
    const idlePosition = knight.style.backgroundPosition;
    assert.ok(idlePosition);
    env.decodeImage = () => Promise.reject(new Error("cannot decode"));
    await knight.dispatch("click");
    assert.equal(knight.style.backgroundImage, "url(img/idle.webp)");
    assert.equal(knight.style.backgroundPosition, idlePosition);
    assert.equal(env.activeIntervals().length, 1);
    assert.equal(env.activeIntervals()[0].ms, 220);
  });
});

test("knight reduced-motion guard shows one frame then rests on its own timer", async () => {
  await withApp({ reducedMotion: true }, async (env) => {
    const knight = env.ids.knight;
    assert.equal(env.activeIntervals().length, 0);
    await knight.dispatch("click");
    assert.equal(knight.style.backgroundImage, "url(img/guard.webp)");
    assert.equal(knight.style.backgroundSize, "1000% 100%");
    assert.equal(knight.style.backgroundPosition, `${(5 / 9) * 100}% 0`);
    assert.equal(env.activeIntervals().length, 1);
    assert.equal(env.activeIntervals()[0].ms, 1500);
    env.tick();
    assert.equal(env.activeIntervals().length, 0);
    assert.equal(knight.style.backgroundImage, "url(img/idle.webp)");
    assert.equal(knight.style.backgroundPosition, "0% 0");
  });
});
