// Dependency-free tests of the browser controllers against deterministic DOM
// stubs. No real network, credentials, clipboard, or infrastructure is used.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { runInNewContext } = require("node:vm");
const { join } = require("node:path");
const source = (file) => readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static", file), "utf8");
const settle = () => new Promise((resolve) => setImmediate(resolve));

class Element {
  constructor() {
    this.textContent = "";
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.children = [];
    this.dataset = {};
    this.attrs = {};
    this.listeners = {};
    this.classList = {
      add() {}, remove() {}, toggle() {},
    };
  }
  addEventListener(name, callback) { this.listeners[name] = callback; }
  setAttribute(name, value) { this.attrs[name] = value; }
  removeAttribute(name) { delete this.attrs[name]; }
  append(child) { this.children.push(child); }
  replaceChildren() { this.children = []; }
  insertRow() { const row = new Element(); this.append(row); return row; }
  insertCell() { return this.insertRow(); }
  focus() { this.focused = true; }
  reportValidity() { return Boolean(this.value); }
  querySelector() { return null; }
}
function harness(ids) {
  const elements = Object.fromEntries(ids.map((name) => [name, new Element()]));
  return { elements, document: {
    getElementById: (name) => elements[name] ?? null,
    querySelector: () => null,
    createElement: () => new Element(),
  }};
}

test("overview uses only the fixed read-only tool, preserves unknown values and labels stale data", async () => {
  const { elements: el, document } = harness([
    "console-view", "console-status", "console-content", "console-refresh",
    "nodes-online", "guests-reported", "guests-running", "node-rows", "guest-rows", "storage-rows",
  ]);
  el["console-view"].dataset.consoleView = "overview";
  el["console-content"].hidden = true;
  document.querySelector = () => ({ content: "fake-csrf" });
  let failed = false;
  const fetch = async (path, options) => {
    assert.equal(path, "/app/api/mcp/call");
    assert.equal(options.method, "POST");
    assert.equal(options.headers["X-CSRF-Token"], "fake-csrf");
    assert.deepEqual(JSON.parse(options.body), { name: "cluster_overview", arguments: { include_storage: true } });
    if (failed) throw new Error("fixture offline");
    return { ok: true, json: async () => ({ result: { structuredContent: {
      nodes: [{ name: "<fixture-node>", status: "online", cpu: 0 }, { name: "offline", status: "unreachable" }],
      vms: [{ vmid: 100, node: "offline", name: "example", type: "qemu", status: "stopped" }],
      storage: [],
    } } }) };
  };
  runInNewContext(source("console.js"), { document, fetch, window: { location: {} } });
  await settle();
  assert.equal(el["console-content"].hidden, false);
  assert.equal(el["nodes-online"].textContent, "1 / 2");
  assert.equal(el["node-rows"].children[0].children[0].textContent, "<fixture-node>");
  assert.equal(el["node-rows"].children[0].children[2].textContent, "0%");
  assert.equal(el["node-rows"].children[1].children[2].textContent, "Unknown");
  assert.match(el["console-status"].textContent, /Partial/);
  failed = true;
  await el["console-refresh"].listeners.click();
  assert.match(el["console-status"].textContent, /Showing the previous snapshot/);
  assert.equal(el["console-content"].hidden, false);
});

test("usage displays actual returned amounts and no reported cap", async () => {
  const { elements: el, document } = harness([
    "console-view", "console-status", "console-content", "console-refresh",
    "spent-5h", "limit-5h", "spent-week", "limit-week", "usage-5h-note", "usage-week-note",
  ]);
  el["console-view"].dataset.consoleView = "usage";
  runInNewContext(source("console.js"), { document, window: { location: {} }, fetch: async (path, opts) => {
    assert.equal(path, "/app/api/usage");
    assert.equal(opts.credentials, "same-origin");
    return { ok: true, json: async () => ({ usage: {
      spent_5h_usd: 1, limit_5h_usd: 2, spent_week_usd: 1, limit_week_usd: 0,
    } }) };
  } });
  await settle();
  assert.match(el["usage-5h-note"].textContent, /50%/);
  assert.equal(el["limit-week"].textContent, "No cap reported");
  assert.match(el["console-status"].textContent, /Usage report loaded/);
});

test("login advances, handles server rejection, then clears credentials on success", async () => {
  const { elements: el, document } = harness([
    "login-form", "step-1", "step-2", "step-3", "toggle-pw", "client_secret", "client_id",
    "to-step-2", "back-to-1", "totp", "verify-btn", "auth-progress", "csrf-token",
    "step-2-error", "step-3-error", "step-3-ok", "finish-btn", "ready-title", "success-client",
    "bearer-expiry", "session-expiry", "client-context", "client-verified", "passkey-unsupported",
  ]);
  const card = new Element();
  document.querySelector = (selector) => selector === ".auth-card" ? card : null;
  el["auth-progress"].children = [new Element(), new Element(), new Element()];
  el["client_id"].value = "test-client";
  el["client_secret"].value = "example-only";
  el["csrf-token"].value = "fake-csrf";
  let accepted = false;
  const fetch = async (path, opts) => {
    assert.equal(path, "/app/login");
    assert.equal(opts.headers["X-CSRF-Token"], "fake-csrf");
    assert.equal(new URLSearchParams(opts.body).get("totp"), "123456");
    return { ok: accepted, json: async () => accepted ? {
      ok: true, client_name: "Fixture client", csrf_token: "rotated-fixture",
      next: "/app/tokens", bearer_expires_at: 2000000000, session_expires_at: 2001000000,
    } : { error: "Incorrect code" }};
  };
  const window = { location: {} };
  runInNewContext(source("login.js"), { document, window, fetch, URLSearchParams });
  assert.equal(el["step-2"].hidden, true);
  el["to-step-2"].listeners.click();
  assert.equal(el["step-1"].hidden, true);
  assert.equal(el["totp"].focused, true);
  assert.equal(el["verify-btn"].disabled, true);
  el["totp"].value = "123456";
  el["totp"].listeners.input();
  assert.equal(el["verify-btn"].disabled, false);
  el["login-form"].listeners.submit({ preventDefault() {} });
  await settle();
  assert.equal(el["step-2-error"].textContent, "Incorrect code");
  assert.equal(el["totp"].value, "");
  assert.equal(el["totp"].attrs["aria-invalid"], "true");
  accepted = true;
  el["totp"].value = "123456";
  el["totp"].listeners.input();
  el["login-form"].listeners.submit({ preventDefault() {} });
  await settle();
  assert.equal(el["step-3"].hidden, false);
  assert.equal(el["client_secret"].value, "");
  assert.equal(el["totp"].value, "");
  assert.equal(el["csrf-token"].value, "rotated-fixture");
  assert.equal(el["ready-title"].focused, true);
  el["finish-btn"].listeners.click();
  assert.equal(window.location.href, "/app/tokens");
});
