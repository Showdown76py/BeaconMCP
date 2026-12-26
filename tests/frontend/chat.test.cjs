const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

function load(name, env = {}) {
  const script = readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static", name), "utf8");
  runInNewContext(script, Object.assign(env, { URL, TextDecoder, TextEncoder }));
  return env;
}

test("SSE decoding handles split UTF-8, CRLF boundaries and multi-line events", async () => {
  const { BeaconChat } = load("chat_render.js");
  const input = ': keepalive\r\n\r\nevent: text_delta\r\ndata: {"text":\r\ndata: "été €"}\r\n\r\nevent: done\ndata: {"status":"error"}\n\n';
  async function* bytes() {
    for (const byte of new TextEncoder().encode(input)) yield new Uint8Array([byte]);
  }
  const seen = [];
  for await (const event of BeaconChat.frames(bytes())) seen.push([event.event, event.data.text || event.data.status]);
  assert.deepEqual(seen, [["text_delta", "été €"], ["done", "error"]]);
});

test("broken or unterminated SSE events never count as a completion", async () => {
  const { BeaconChat } = load("chat_render.js");
  for (const frame of ['event: done\ndata: {}\n', 'event: done\ndata: null\n\n', 'event: done\ndata: {bad\n\n']) {
    await assert.rejects(async () => {
      for await (const _ of BeaconChat.frames([new TextEncoder().encode(frame)])) assert.fail("unexpected completion");
    }, /stream/);
  }
});

test("review text exposes direction controls and hidden line boundaries", () => {
  const { BeaconChat } = load("chat_render.js");
  assert.equal(BeaconChat.inspect("host\u202E\nname"), "host\\u202e\\nname");
  assert.match(BeaconChat.impact("proxmox_vm_restart"), /interrupt/i);
  assert.match(BeaconChat.impact("ssh_run"), /command/i);
});

test("transient, refused and unknown states have distinct labels", () => {
  const { BeaconChat } = load("chat_render.js");
  const states = ["pending", "running", "ok", "partial", "error", "rejected", "expired", "invalidated", "unknown", "cancelled"];
  assert.equal(new Set(states.map((key) => BeaconChat.outcome(key))).size, states.length);
  assert.equal(BeaconChat.outcome("constructor"), BeaconChat.outcome("unknown"));
});

test("panel handshake checks the window and opaque origin before accepting any request", () => {
  const { BeaconPanels } = load("panel_host.js");
  const source = {};
  const request = { jsonrpc: "2.0", id: 1, method: "ui/initialize", params: {} };
  const message = { source, origin: "null", data: request };
  assert.equal(BeaconPanels.accepts(message, source), true);
  assert.equal(BeaconPanels.accepts({ ...message, source: {} }, source), false);
  assert.equal(BeaconPanels.accepts({ ...message, origin: "https://example.test" }, source), false);
  assert.equal(BeaconPanels.accepts({ ...message, data: { ...request, id: [] } }, source), false);
  assert.equal(BeaconPanels.accepts({ ...message, data: { ...request, params: [] } }, source), false);
  assert.equal(BeaconPanels.accepts({ ...message, data: { ...request, jsonrpc: "1.0" } }, source), false);
});

test("saved history only requests bundled panels for their own read-only tools", () => {
  const { BeaconPanels } = load("panel_host.js");
  const uri = "ui://beaconmcp/cluster-panel.html";
  assert.equal(BeaconPanels.matches("cluster_overview_interactive", uri), true);
  assert.equal(BeaconPanels.matches("proxmox_vm_restart", uri), false);
  assert.equal(BeaconPanels.matches("cluster_overview_interactive", uri + "?mode=server"), false);
  assert.equal(BeaconPanels.matches("constructor", null), false);
});
