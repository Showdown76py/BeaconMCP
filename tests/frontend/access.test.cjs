const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { runInNewContext } = require("node:vm");
const { join } = require("node:path");

const source = readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static/tokens.js"), "utf8");

function element(values = {}) {
  const events = {};
  return {
    addEventListener(type, fn) { events[type] = fn; },
    emit(type, payload = {}) { return events[type](payload); },
    focus() { this.focused = true; },
    getAttribute(key) { return this[key]; },
    setAttribute(key, value) { this[key] = value; },
    removeAttribute(key) {
      if (key === "data-error") delete this.dataset.error;
      else delete this[key];
    },
    dataset: {}, textContent: "", ...values,
  };
}

function load({ writeText, keys, create } = {}) {
  const secret = element({ value: "temporary value", textContent: "temporary value", closest: () => ({ open: false }) });
  const button = element({ hidden: true, dataset: { copyTarget: "issued-value" } });
  const feedback = element();
  const otp = element({ value: "111111" });
  const title = element();
  const link = element();
  const details = element({ open: true, querySelector: key => key === "summary" ? title : otp });
  const register = element();
  const status = element();
  const form = element({
    elements: { label: element({ value: " Notebook " }), csrf_token: { value: "fixture" } },
    querySelector: key => key === "button" ? register : status,
  });
  const elements = {
    "create-token": create,
    "issued-value": secret, "issued-value-status": feedback, "passkey-form": form,
    "create-passkey": element({ hidden: true }), "passkey-help": element(),
  };
  const requests = [];
  const navigations = [];
  const window = element({ BeaconPasskeys: keys, location: { replace: url => navigations.push(url) } });
  const document = {
    body: { append() {} },
    getElementById: key => elements[key],
    createElement() { return { submit() { requests.push([this.method, this.action]); } }; },
    querySelector: () => ({ href: "/app/tokens" }),
    querySelectorAll: key => ({
      'a[href="#create-token"]': [link],
      "[data-copy-target]": [button],
      ".access details": [details],
      'input[name="totp"]': [otp],
    })[key] || [],
  };
  runInNewContext(source, {
    document, window, navigator: { clipboard: { writeText } }, setTimeout() {}, clearTimeout() {},
  });
  return { secret, button, feedback, otp, title, link, details, form, register, status, elements, requests, navigations, window };
}

test("the guide opens creation without fragment navigation stealing focus", () => {
  const target = element();
  const create = element({ tagName: "DETAILS", open: false, querySelector: () => target });
  const { link } = load({ create });
  let jumps = 0;
  const preventDefault = () => jumps++;
  link.emit("click", { preventDefault, metaKey: true });
  assert.equal(create.open, false);
  link.emit("click", { preventDefault });
  assert.equal(jumps, 1);
  assert.equal(create.open, true);
  assert.equal(target.focused, true);
  load({ create: element({ tagName: "P" }) }).link.emit("click", { preventDefault });
  assert.equal(jumps, 1);
});

test("copy waits for the clipboard and gives a manual fallback on rejection", async () => {
  let finish;
  const seen = [];
  const { secret, button, feedback } = load({
    writeText(value) {
      seen.push(value);
      return new Promise((resolve, reject) => { finish = { resolve, reject }; });
    },
  });
  assert.equal(button.hidden, false);
  const first = button.emit("click");
  assert.equal(button.getAttribute("aria-disabled"), "true");
  assert.ok(!button.disabled);
  await button.emit("click");
  assert.equal(seen.length, 1);
  assert.equal(feedback.textContent, "");
  finish.reject(new Error("denied"));
  await first;
  assert.match(feedback.textContent, /Reveal the value/);
  assert.ok(!button.getAttribute("aria-disabled"));
  const second = button.emit("click");
  finish.resolve();
  await second;
  assert.match(feedback.textContent, /Copied/);
  assert.deepEqual(seen, [secret.textContent, secret.textContent]);
});

test("cancel returns focus to the summary and navigation clears transient values", () => {
  const { window, secret, otp, details, title, navigations } = load();
  details.emit("keydown", { key: "Escape" });
  assert.equal(details.open, false);
  assert.equal(title.focused, true);
  details.emit("toggle");
  assert.equal(otp.value, "");
  otp.value = "222222";
  window.emit("pagehide");
  assert.equal(otp.value, "");
  assert.equal(secret.textContent, "");
  assert.equal(secret.value, "");
  window.emit("pageshow", { persisted: true });
  assert.deepEqual(navigations, ["/app/tokens"]);
});

test("unsupported browsers keep the native passkey help and hide enrollment", () => {
  const { elements } = load({ keys: { supported: () => false } });
  assert.equal(elements["create-passkey"].hidden, true);
  assert.ok(!elements["passkey-help"].hidden);
});

test("passkey enrollment binds the displayed name and CSRF, then gets a fresh list exactly once", async () => {
  const calls = [];
  let done;
  const { form, register, requests } = load({
    keys: {
      supported: () => true,
      enroll(url, payload, csrf) {
        calls.push([url, payload.label, csrf]);
        return new Promise(resolve => { done = resolve; });
      },
    },
  });
  let prevented = 0;
  const submit = () => form.emit("submit", { preventDefault() { prevented++; } });
  const pending = submit();
  await submit();
  assert.equal(prevented, 2);
  assert.equal(register.disabled, true);
  assert.deepEqual(calls, [["/app/api/passkeys/register", "Notebook", "fixture"]]);
  assert.deepEqual(requests, []);
  done({ label: "Notebook" });
  await pending;
  assert.deepEqual(requests, [["get", "/app/tokens#passkeys"]]);
});

test("an expired session can never be presented as a registered device", async () => {
  const { form, register, status, requests } = load({
    keys: { supported: () => true, async enroll() { throw new Error("bearer_expired"); } },
  });
  await form.emit("submit", { preventDefault() {} });
  assert.match(status.textContent, /Session expired/);
  assert.equal(register.disabled, false);
  assert.equal(register.focused, true);
  assert.deepEqual(requests, []);
});
