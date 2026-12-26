const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

const source = readFileSync(join(__dirname, "../../src/beaconmcp/proxmox/apps/bridge.js"), "utf8");
const origin = "https://host.example";
const version = "2026-01-26";
const ready = { protocolVersion: version, hostCapabilities: { serverTools: {} }, hostContext: { theme: "dark" } };

function frame() {
  const events = {};
  const timers = new Map();
  const posts = [];
  const failures = [];
  const results = [];
  const parent = { postMessage: (msg, target) => posts.push({ ...msg, target }) };
  const window = {
    parent,
    addEventListener(name, fn) { events[name] = fn; },
    removeEventListener(name) { delete events[name]; },
  };
  const document = {
    body: { getBoundingClientRect: () => ({ height: 185.75 }) },
    documentElement: { clientWidth: 390, dataset: {} },
  };
  const { MCPApp, Panel } = runInNewContext(source + "\n;({MCPApp, Panel})", {
    window, document,
    setTimeout(fn, duration) { timers.set(fn, duration); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
  });
  const start = MCPApp.connect({
    name: "fixture",
    onResult(data, args) { results.push({ data, args }); },
    onContext() {},
    onFail(error) { failures.push(error.message); },
  });
  function send(message, overrides = {}) {
    events.message?.({ source: parent, origin, data: { jsonrpc: "2.0", ...message }, ...overrides });
  }
  async function connect(result = ready, overrides) {
    send({ id: 1, result }, overrides);
    await start;
  }
  function advance(duration) {
    for (const [fn, ms] of [...timers]) {
      if (ms === duration) { timers.delete(fn); fn(); }
    }
  }
  return { send, posts, timers, connect, results, failures, app: MCPApp, Panel, document, advance, start };
}

test("only the parent can initialize, then its origin is pinned", async () => {
  const f = frame();
  assert.equal(f.posts[0].method, "ui/initialize");
  assert.equal(f.posts[0].params.protocolVersion, version);
  f.send({ id: 1, result: ready }, { source: {} });
  f.send({ id: 1, result: ready, error: {} });
  f.send({ jsonrpc: "1.0", id: 1, result: ready });
  assert.equal(f.posts.length, 1);
  await f.connect();
  assert.equal(f.posts[1].method, "ui/notifications/initialized");
  assert.equal(f.posts[1].target, origin);
  assert.equal(f.posts[2].params.height, 186);
  const event = { method: "ui/notifications/host-context-changed", params: { theme: "light" } };
  f.send(event, { origin: "https://different.example" });
  assert.equal(f.document.documentElement.dataset.theme, "dark");
  f.send(event);
  assert.equal(f.document.documentElement.dataset.theme, "light");
});

test("opaque parent still needs a matching window and a valid host result", async () => {
  const f = frame();
  await f.connect(ready, { origin: "null" });
  assert.equal(f.posts[1].target, "*");
  const input = { method: "ui/notifications/tool-input", params: { arguments: { node: "fixture" } } };
  const result = {
    method: "ui/notifications/tool-result",
    params: { content: [{ type: "text", text: JSON.stringify({ status: "running" }) }] },
  };
  f.send(input, { origin: "null" });
  f.send(result, { origin: "null", source: {} });
  assert.equal(f.results.length, 0);
  f.send(result, { origin: "null" });
  f.send(result, { origin: "null" });
  assert.equal(f.results.length, 1);
  assert.equal(f.results[0].data.status, "running");
  assert.equal(f.results[0].args.node, "fixture");
  assert.equal(f.timers.size, 0);
});

test("a host request with the same id cannot complete an outgoing tool call", async () => {
  const f = frame();
  await f.connect();
  const reply = f.app.callTool("proxmox_vm_panel", { node: "fixture", vmid: 101 });
  const { id } = f.posts.at(-1);
  f.send({ id, method: "ping" });
  assert.equal(f.posts.at(-1).id, id);
  assert.equal(f.posts.at(-1).result.constructor.name, "Object");
  f.send({ id, result: { structuredContent: { vmid: 101 } } });
  assert.equal((await reply).vmid, 101);
});

test("missing capabilities never dispatch tool, message or context requests", async () => {
  const f = frame();
  await f.connect({ ...ready, hostCapabilities: {} });
  const count = f.posts.length;
  await assert.rejects(f.app.callTool("proxmox_vm_stop", {}), /does not allow/);
  assert.equal(await f.app.sendMessage("hello"), false);
  assert.equal(await f.app.display("fullscreen"), false);
  await f.app.updateModelContext({ status: "changed" });
  assert.equal(f.posts.length, count);
});

test("timeouts and incompatible versions stop initialization", async () => {
  const missing = frame();
  missing.advance(5000);
  await missing.start;
  assert.match(missing.failures[0], /did not start/);
  const incompatible = frame();
  await incompatible.connect({ ...ready, protocolVersion: "other" });
  assert.match(incompatible.failures[0], /Incompatible/);
  assert.equal(incompatible.posts.length, 1);
});

test("an absent result reports a delay, a late result still arrives once", async () => {
  const f = frame();
  await f.connect();
  f.advance(20000);
  assert.match(f.failures[0], /Still waiting/);
  f.send({ method: "ui/notifications/tool-result", params: { structuredContent: { partial: true, errors: ["fixture"] } } });
  assert.equal(f.results.length, 1);
  assert.equal(f.results[0].data.partial, true);
});

test("tool errors, unreadable content and cancellation never deliver a success", async () => {
  for (const params of [
    { isError: true, structuredContent: { status: "success" } },
    { structuredContent: { error: "fixture" } },
    { structuredContent: { errors: ["fixture"] } },
    { content: [{ type: "text", text: "not json" }] },
  ]) {
    const f = frame();
    await f.connect();
    f.send({ method: "ui/notifications/tool-result", params });
    assert.equal(f.failures.length, 1);
    assert.equal(f.results.length, 0);
  }
  const f = frame();
  await f.connect();
  f.send({ method: "ui/notifications/tool-cancelled", params: {} });
  assert.match(f.failures[0], /cancelled/);
  assert.equal(f.results.length, 0);
  assert.equal(f.timers.size, 0);
});

test("no retry on timeout, and only explicit pre-dispatch refusals retain the reason", async () => {
  for (const code of [-32003, -32603, null]) {
    const f = frame();
    await f.connect();
    const reply = f.app.callTool("proxmox_vm_stop", { node: "fixture", vmid: 101 });
    if (code === null) f.advance(30000);
    else f.send({ id: f.posts.at(-1).id, error: { code, message: "Denied", data: { reason: "role_required" } } });
    await assert.rejects(reply, error => error.refusal === (code === -32003 ? "role_required" : undefined));
    assert.equal(f.posts.filter(row => row.method === "tools/call").length, 1);
  }
});

test("teardown acknowledges, rejects pending work and stops all dispatch", async () => {
  const f = frame();
  await f.connect();
  const reply = f.app.callTool("proxmox_vm_panel", { node: "fixture", vmid: 101 });
  f.send({ method: "ui/resource-teardown", id: 9, params: {} });
  await assert.rejects(reply, /closed/);
  assert.equal(f.posts.at(-1).id, 9);
  assert.equal(f.timers.size, 0);
  assert.equal(f.app.supports("serverTools"), false);
  f.send({ method: "ping", id: 10 });
  assert.equal(f.posts.at(-1).id, 9);
});

test("task reads require a matching identity, stopped worker and explicit OK", async () => {
  const f = frame();
  await f.connect();
  const node = "pve1";
  const upid = "UPID:pve1:12345678:123456789:12345678:qmstart:101:demo@pve:";
  const confirmed = { node, upid, state: "succeeded", status: "stopped", exitstatus: "OK" };
  await assert.rejects(f.Panel.readTask(node, "UPID:1"), /reference/);
  assert.equal(f.posts.filter(row => row.method === "tools/call").length, 0);
  for (const override of [
    { node: "other" }, { upid: upid.replace("101", "202") },
    { status: "running" }, { state: "unknown" }, { exitstatus: "failed" }, { exitstatus: null },
  ]) {
    const reply = f.Panel.readTask(node, upid);
    f.send({ id: f.posts.at(-1).id, result: { structuredContent: { ...confirmed, ...override } } });
    await assert.rejects(reply, /identity|terminal/);
  }
  const reply = f.Panel.readTask(node, upid);
  f.send({ id: f.posts.at(-1).id, result: { structuredContent: confirmed } });
  assert.equal((await reply).state, "succeeded");
});
