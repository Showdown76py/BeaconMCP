const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

function load(name, env) {
  const source = readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static", name), "utf8");
  runInNewContext(source, env);
}

const settle = () => new Promise(resolve => setImmediate(resolve));

function review({ answer = {}, params = {}, signIn, enroll, locked = false } = {}) {
  const elements = {};
  const field = id => elements[id] ??= {
    hidden: ["review-title", "step-done", "auth-error", "passkey-block", "passkey-add-block"].includes(id),
    disabled: id === "totp" && locked,
    textContent: "", value: "",
    addEventListener(type, handler) { this[type] = handler; },
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { delete this[name]; },
    focus() { this.focused = true; },
  };
  const sent = [];
  const window = { BeaconPasskeys: {
    supported: () => true, signIn, enroll, describeError: error => error.message,
  } };
  const document = { getElementById: field };
  class FormData {
    constructor() { return new URLSearchParams({ ...params, totp: "123456" }); }
  }
  async function fetch(url, options) {
    sent.push(options);
    return { ok: answer.ok, json: async () => answer };
  }
  load("authorize.js", { window, document, FormData, URLSearchParams, fetch });
  const submit = () => field("authorize-form").submit({ preventDefault() {} });
  return { field, submit, sent };
}

const approved = { ok: true, ticket: "fixture", ticket_expires_at: 1950000000, access_expires_at: 1951000000 };
const params = { client_id: "demo", state: "spaces & symbols", resource: "https://local.example/mcp" };

test("one submission carries all parameters and gives both decisions the same ticket", async () => {
  const { field, submit, sent } = review({ params, answer: approved });
  submit();
  submit();
  await settle();
  assert.equal(sent.length, 1);
  assert.deepEqual(Object.fromEntries(sent[0].body), { ...params, totp: "123456" });
  assert.equal(field("ticket").value, approved.ticket);
  assert.equal(field("deny-ticket").value, approved.ticket);
  assert.equal(field("step-done").hidden, false);
  assert.equal(field("review-title").hidden, false);
  assert.equal(field("review-title").focused, true);
  assert.equal(field("finish-btn").focused, undefined);
});

test("enrollment returns to its result before either decision", async () => {
  const { field, submit } = review({
    answer: { ...approved, passkeys_enabled: true },
    enroll: async () => {},
  });
  submit();
  await settle();
  await field("add-passkey-btn").click();
  assert.equal(field("passkey-add-block").hidden, true);
  assert.equal(field("passkey-ok").hidden, false);
  assert.equal(field("passkey-ok").focused, true);
  for (const id of ["finish-btn", "deny-btn"]) {
    assert.equal(field(id).disabled, false);
    assert.equal(field(id).focused, undefined);
  }
});

test("incomplete verification never opens review", async () => {
  const { field, submit } = review({ answer: { ok: true, ticket: "" } });
  submit();
  await settle();
  assert.equal(field("step-done").hidden, true);
  assert.equal(field("review-title").hidden, true);
  assert.equal(field("finish-btn").disabled, true);
  assert.equal(field("auth-error").hidden, false);
  assert.equal(field("verify-btn").disabled, false);
});

test("a code lockout leaves independent methods usable", async () => {
  const { field, submit } = review({ answer: { ok: false, locked: true } });
  submit();
  await settle();
  assert.equal(field("totp").disabled, true);
  assert.equal(field("verify-btn").disabled, true);
  assert.equal(field("auth-error").focused, true);
  assert.match(field("auth-error").textContent, /Reload/);
  assert.equal(field("passkey-btn").disabled, false);
  assert.equal(field("oidc-btn").disabled, false);
});

test("cancelled passkeys release verification and never forward the typed code", async () => {
  let payload;
  const { field } = review({ params, signIn: async (url, first, last) => {
    payload = JSON.parse(JSON.stringify(last.params));
    throw new Error("Cancelled");
  } });
  field("passkey-btn").click();
  await settle();
  assert.deepEqual(payload, params);
  assert.equal(field("verify-btn").disabled, false);
  assert.equal(field("passkey-btn").disabled, false);
  assert.equal(field("auth-error").textContent, "Cancelled");
});

test("passkey controls require a secure context and a hostname", () => {
  const navigator = { credentials: { create() {}, get() {} } };
  const window = { isSecureContext: true, PublicKeyCredential: {}, location: {} };
  load("webauthn.js", { window, navigator });
  for (const host of ["127.0.0.1", "192.0.2.1", "[::1]", "[2001:db8::1]"]) {
    window.location.hostname = host;
    assert.equal(window.BeaconPasskeys.supported(), false);
  }
  for (const host of ["localhost", "lab.example"]) {
    window.location.hostname = host;
    assert.equal(window.BeaconPasskeys.supported(), true);
  }
  window.isSecureContext = false;
  assert.equal(window.BeaconPasskeys.supported(), false);
});
