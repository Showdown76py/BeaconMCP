const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

function load(name, env = {}) {
  const script = readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static", name), "utf8");
  runInNewContext(script, Object.assign(env, { URL, TextDecoder }));
  return env;
}

test("theme choices override the OS until System is selected again", () => {
  const media = "(prefers-color-scheme: dark)";
  const sheet = { media };
  const dark = { matches: false, addEventListener(name, fn) { this[name] = fn; } };
  const select = { addEventListener(name, fn) { this[name] = fn; } };
  const nodes = { "theme-mode": select, "theme-control": { hidden: true }, "theme-dark": sheet };
  const root = { dataset: {} };
  const document = {
    documentElement: root, getElementById: key => nodes[key],
    addEventListener(name, fn) { this[name] = fn; },
  };
  const window = {
    matchMedia: query => query === media ? dark : {},
    addEventListener(name, fn) { this[name] = fn; },
  };
  let saved = { theme: "dark", sidebar: false };
  const localStorage = {
    getItem: () => JSON.stringify(saved),
    setItem(key, value) { saved = JSON.parse(value); },
  };
  load("theme.js", { document, window, localStorage });
  assert.equal(sheet.media, "all");
  assert.equal(root.dataset.theme, "dark");
  document.DOMContentLoaded();
  assert.equal(select.value, "dark");
  select.value = "light";
  select.change();
  dark.matches = true;
  dark.change();
  assert.equal(sheet.media, "not all");
  assert.equal(root.dataset.theme, "light");
  assert.deepEqual(saved, { theme: "light", sidebar: false });
  select.value = "auto";
  select.change();
  assert.equal(sheet.media, media);
  assert.equal(root.dataset.theme, "dark");
  dark.matches = false;
  dark.change();
  assert.equal(root.dataset.theme, "light");
  saved.theme = "dark";
  window.storage({ key: "beaconmcp-ui-state" });
  assert.equal(sheet.media, "all");
  assert.equal(select.value, "dark");
});

test("leaving the mobile menu by keyboard restores the content without stealing focus", () => {
  const events = {};
  const toggle = {
    hidden: true, attrs: {}, addEventListener(name, fn) { this[name] = fn; },
    setAttribute(key, value) { this.attrs[key] = value; }, focus() { document.activeElement = this; },
  };
  const nav = { hidden: false, contains(node) { return node?.inMenu; } };
  const nodes = { navigation: nav, "menu-toggle": toggle };
  const document = {
    documentElement: { dataset: {} }, getElementById(key) { return nodes[key]; },
    querySelector() { return { addEventListener() {} }; },
    addEventListener(name, fn) { events[name] = fn; },
  };
  const window = {
    matchMedia: () => ({ matches: true, addEventListener() {} }),
    addEventListener() {},
  };
  load("theme.js", { document, window });
  events.DOMContentLoaded();
  assert.equal(toggle.hidden, false);
  toggle.click();
  const tabTo = target => {
    events.keydown({ key: "Tab", target: document.activeElement });
    document.activeElement = target;
    events.focusin?.({ target });
    events.keyup?.({ key: "Tab", target });
  };
  tabTo({ inMenu: true });
  assert.equal(nav.hidden, false);
  const next = {};
  tabTo(next);
  assert.equal(nav.hidden, true);
  assert.equal(toggle.attrs["aria-expanded"], "false");
  assert.equal(document.activeElement, next);
  toggle.click();
  events.keydown({ key: "Escape" });
  assert.equal(document.activeElement, toggle);
});

test("a complete SSE event cannot skip the size limit in one chunk", async () => {
  const { BeaconChat } = load("chat_render.js");
  const input = 'event: text_delta\ndata: {"text":"' + "x".repeat(4 * 1024 * 1024) + '"}\n\n';
  const event = new TextEncoder().encode(input);
  await assert.rejects(async () => {
    for await (const _ of BeaconChat.frames([event])) assert.fail("oversized event was delivered");
  }, /too large/);
});

test("finished and interrupted streams cannot ask for another approval", async () => {
  const { BeaconChat } = load("chat_render.js");
  for (const end of ["done", "error", "aborted", "session_expired"]) {
    const input = "event: " + end + "\ndata: {}\n\nevent: tool_confirm_required\ndata: {}\n\n";
    const seen = [];
    await assert.rejects(async () => {
      for await (const frame of BeaconChat.frames([new TextEncoder().encode(input)])) seen.push(frame.event);
    }, /stream/);
    assert.deepEqual(seen, [end]);
  }
});

test("an optional title can follow completion and a budget update can follow refusal", async () => {
  const { BeaconChat } = load("chat_render.js");
  for (const pair of [["done", "title_updated"], ["error", "usage_update"], ["error", "done"]]) {
    const input = pair.map(event => "event: " + event + "\ndata: {}\n\n").join("");
    const seen = [];
    for await (const frame of BeaconChat.frames([new TextEncoder().encode(input)])) seen.push(frame.event);
    assert.deepEqual(seen, pair);
  }
});

class Control {
  constructor() {
    this.children = [];
    this.style = {};
    this.dataset = {};
    this.value = "";
  }
  addEventListener(name, fn) { this[name] = fn; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute() {}
  removeAttribute() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() { this.focused = true; }
  get isConnected() { return true; }
}

function assistant(prefix = "") {
  const elements = new Map();
  function get(id) {
    if (!elements.has(id)) elements.set(id, new Control());
    return elements.get(id);
  }
  const document = {
    getElementById: get, querySelector: get, querySelectorAll: () => [], createElement: () => new Control(),
  };
  const window = new Control();
  const turns = [];
  const conversation = { id: "saved", title: "Existing conversation" };
  const fetch = async (path, request) => {
    if (path === "/app/api/chat/stream") {
      turns.push(JSON.parse(request.body));
      return {
        ok: true, headers: { get: () => "text/event-stream" },
        body: [new TextEncoder().encode(prefix + 'event: done\ndata: {"status":"complete"}\n\n')],
      };
    }
    const data = path === "/app/api/usage" ? { tracking: false } :
      request.method === "GET" && path.endsWith("conversations") ? { conversations: [conversation] } : { conversation };
    return { ok: true, json: async () => data };
  };
  const { BeaconChat } = load("chat_render.js", { document });
  let bindings;
  const BeaconPanels = { create(options) { bindings = options; return { closeAll() {} }; } };
  load("chat.js", {
    BeaconChat, BeaconPanels, fetch, window, document, AbortController, performance,
    setInterval() {}, clearInterval() {},
  });
  async function openSaved() {
    get("open-history").onclick();
    await new Promise(resolve => setImmediate(resolve));
    await get("conv-list").children[0].children[0].click();
  }
  return { get, turns, bindings, openSaved, window };
}

test("unsubmitted drafts stay with the conversation until the page closes", async () => {
  const { get, openSaved, window } = assistant();
  const input = get("composer-input");
  input.value = "unsent in a new chat";
  await openSaved();
  assert.equal(input.value, "");
  input.value = "unsent in a saved chat";
  get("new-chat").onclick();
  assert.equal(input.value, "unsent in a new chat");
  await openSaved();
  assert.equal(input.value, "unsent in a saved chat");
  window.pagehide();
  get("new-chat").onclick();
  assert.equal(input.value, "");
});

test("context preview matches the most recent eight attachments in the next turn", async () => {
  const { get, bindings, turns } = assistant();
  for (let n = 1; n <= 9; n++) bindings.changeContext(n, { tool: "fixture", structured: { n } });
  bindings.changeContext(2, { tool: "fixture", structured: { n: 10 } });
  get("review-context").onclick();
  const preview = JSON.parse(get("context-preview").textContent);
  assert.deepEqual(preview.map(item => item.structured.n), [3, 4, 5, 6, 7, 8, 9, 10]);
  get("context-review").close();
  get("composer-input").value = "inspect";
  await get("composer").submit({ preventDefault() {} });
  assert.equal(turns.length, 1);
  assert.deepEqual(turns[0].app_context, preview);
  assert.equal(get("context").hidden, true);
});

const approval = {
  id: "request", approval_id: "one", expires_in: 30, name: "proxmox_vm_stop",
  question: "Shut down VM 101 on atlas?", args: { node: "atlas", vmid: 101 },
};

async function review(data) {
  const { get } = assistant("event: tool_confirm_required\ndata: " + JSON.stringify(data) + "\n\n");
  Object.assign(get("action-review"), { scrollHeight: 950, clientHeight: 550, scrollTop: 400 });
  get("composer-input").value = "inspect";
  await get("composer").submit({ preventDefault() {} });
  return get;
}

test("a scrolling review starts at the target, then closes at stream end", async () => {
  const get = await review(approval);
  assert.equal(get("review-title").focused, true);
  assert.equal(get("action-review").scrollTop, 0);
  assert.equal(get("action-review").open, false);
});

test("incomplete prompts cannot offer approval", async () => {
  for (const extra of [{ question: " " }, { id: null }, { args: [] }, { name: null }, { approval_id: 23 }]) {
    const get = await review({ ...approval, ...extra });
    assert.equal(get("action-review").open, undefined);
  }
});
