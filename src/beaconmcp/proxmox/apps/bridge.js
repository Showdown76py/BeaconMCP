const MCPApp = (() => {
  "use strict";
  const version = "2026-01-26";
  const pending = new Map();
  const record = value => Boolean(value && typeof value === "object" && !Array.isArray(value));
  let nextId = 0;
  let ready = false;
  let closed = false;
  let origin = null;
  let caps = {};
  let context = {};
  let hostName;
  let input = {};
  let handlers;
  let received = false;
  let resultTimeout;
  let observer;
  let lastSize;

  function send(message) {
    if (closed) return;
    // a sandboxed parent can have an opaque origin
    window.parent.postMessage({ jsonrpc: "2.0", ...message }, origin && origin !== "null" ? origin : "*");
  }

  function request(method, params, timeout = 30000) {
    if (closed) return Promise.reject(new Error("Panel closed."));
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(method === "ui/initialize"
          ? "This host did not start the panel. Reopen it in an MCP Apps host."
          : "The host did not respond in time."));
      }, timeout);
      pending.set(id, { resolve, reject, timer, method });
      send({ id, method, params });
    });
  }

  function reportSize() {
    if (!ready || closed) return;
    const width = document.documentElement.clientWidth;
    const height = Math.ceil(document.body.getBoundingClientRect().height);
    if (!width || !height || (lastSize?.width === width && lastSize.height === height)) return;
    lastSize = { width, height };
    send({ method: "ui/notifications/size-changed", params: lastSize });
  }

  function close() {
    if (closed) return;
    closed = true;
    clearTimeout(resultTimeout);
    observer?.disconnect();
    window.removeEventListener("message", receive);
    window.removeEventListener("resize", reportSize);
    for (const ticket of pending.values()) {
      clearTimeout(ticket.timer);
      ticket.reject(new Error("Panel closed."));
    }
    pending.clear();
    handlers.onClose?.();
  }

  function data(result) {
    if (!record(result)) throw new Error("Missing tool result.");
    let value = result.structuredContent;
    const text = result.content?.find?.(item => item?.type === "text")?.text;
    if (value == null && typeof text === "string") {
      try { value = JSON.parse(text); } catch { value = null; }
    }
    const errors = Array.isArray(value?.errors) ? value.errors.length : value?.errors;
    if (result.isError || (record(value) && ("error" in value || errors && value.partial !== true))) {
      const detail = typeof value?.error === "string" ? value.error : text;
      throw new Error(typeof detail === "string" && !detail.startsWith("{")
        ? detail.slice(0, 360) : "The tool reported an error.");
    }
    if (!record(value)) throw new Error("The tool returned an unreadable result.");
    return value;
  }

  function applyContext(changes) {
    if (!record(changes)) return;
    context = { ...context, ...changes };
    const root = document.documentElement;
    if (["light", "dark"].includes(context.theme)) root.dataset.theme = context.theme;
    if (["inline", "fullscreen"].includes(context.displayMode)) root.dataset.mode = context.displayMode;
    if (changes.styles) {
      const colors = changes.styles.variables;
      for (const name of ["background-primary", "background-secondary", "text-primary", "text-secondary",
                         "border-primary", "border-secondary", "text-success", "text-danger", "text-warning", "ring-primary"]) {
        const key = "--color-" + name;
        const value = colors?.[key];
        if (typeof value === "string" && CSS.supports("color", value) && !value.includes("var(")) {
          root.style.setProperty(key, value);
        } else root.style.removeProperty(key);
      }
    }
    handlers.onContext(context, hostName);
  }

  function receive(event) {
    if (event.source !== window.parent || (origin !== null && event.origin !== origin)) return;
    const msg = event.data;
    if (!record(msg) || msg.jsonrpc !== "2.0") return;
    if (!("method" in msg)) {
      const ticket = pending.get(msg.id);
      if (!ticket || ("result" in msg) === ("error" in msg)) return;
      pending.delete(msg.id);
      clearTimeout(ticket.timer);
      if (ticket.method === "ui/initialize") origin = event.origin;
      if ("error" in msg) {
        const error = new Error(typeof msg.error?.message === "string" && msg.error.message || "The host rejected the request.");
        if (msg.error?.code === -32003) error.refusal = msg.error.data?.reason;
        ticket.reject(error);
      } else ticket.resolve(msg.result);
      return;
    }
    if (!ready) return;
    if (msg.id != null) {
      if (msg.method === "ui/resource-teardown" || msg.method === "ping") {
        send({ id: msg.id, result: {} });
        if (msg.method === "ui/resource-teardown") close();
      } else {
        send({ id: msg.id, error: { code: -32601, message: "Unsupported method." } });
      }
      return;
    }
    if (msg.method === "ui/notifications/host-context-changed") {
      applyContext(msg.params);
    } else if (!received && msg.method === "ui/notifications/tool-input") {
      input = record(msg.params?.arguments) ? msg.params.arguments : {};
    } else if (!received && msg.method === "ui/notifications/tool-result") {
      received = true;
      clearTimeout(resultTimeout);
      try { handlers.onResult(data(msg.params), input); }
      catch (error) { handlers.onFail(error); }
    } else if (!received && msg.method === "ui/notifications/tool-cancelled") {
      received = true;
      clearTimeout(resultTimeout);
      handlers.onFail(new Error("The host cancelled this tool call. Reopen the panel to try again."));
    }
  }

  async function connect(options) {
    handlers = options;
    if (window.parent === window) {
      handlers.onFail(new Error("Open this panel from a tool result in an MCP Apps host."));
      return;
    }
    window.addEventListener("message", receive);
    window.addEventListener("pagehide", close, { once: true });
    try {
      const host = await request("ui/initialize", {
        appInfo: { name: options.name, version: "1.0.0" },
        appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
        protocolVersion: version,
      }, 5000);
      if (host?.protocolVersion !== version || !record(host.hostCapabilities) || !record(host.hostContext)) {
        throw new Error("Incompatible MCP Apps host. Check the host version.");
      }
      hostName = host.hostInfo?.name;
      caps = host.hostCapabilities;
      applyContext(host.hostContext);
      ready = true;
      send({ method: "ui/notifications/initialized", params: {} });
      resultTimeout = setTimeout(() => {
        if (!received) handlers.onFail(new Error("Still waiting for the tool result. Check the host connection."));
      }, 20000);
      if (typeof ResizeObserver === "function") {
        observer = new ResizeObserver(reportSize);
        observer.observe(document.body);
      }
      window.addEventListener("resize", reportSize);
      reportSize();
    } catch (error) {
      if (!closed) handlers.onFail(error);
      close();
    }
  }

  function supports(feature, modality) {
    return !closed && record(caps[feature]) && (!modality || record(caps[feature][modality]));
  }

  async function callTool(name, args) {
    if (!ready || !supports("serverTools")) throw new Error("This host does not allow tool calls.");
    return data(await request("tools/call", { name, arguments: args }));
  }

  async function sendMessage(text) {
    if (!supports("message", "text")) return false;
    const result = await request("ui/message", { role: "user", content: [{ type: "text", text }] });
    return record(result) && !result.isError;
  }

  async function updateModelContext(snapshot) {
    const params = {};
    if (supports("updateModelContext", "text")) params.content = [{ type: "text", text: JSON.stringify(snapshot) }];
    if (supports("updateModelContext", "structuredContent")) params.structuredContent = snapshot;
    if (Object.keys(params).length) await request("ui/update-model-context", params);
  }

  async function display(mode) {
    if (!Array.isArray(context.availableDisplayModes) || !context.availableDisplayModes.includes(mode)) return false;
    const result = await request("ui/request-display-mode", { mode });
    if (result?.mode !== mode) return false;
    applyContext({ displayMode: mode });
    return true;
  }

  return { connect, callTool, sendMessage, updateModelContext, supports, display, reportSize, record };
})();

const Panel = (() => {
  "use strict";
  const id = key => document.getElementById(key);
  const number = value => typeof value === "number" && Number.isFinite(value) && value >= 0;
  const unit = (value, suffix = "") => number(value) ? String(value) + suffix : "Unknown";
  const validNode = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._@+-]*$/.test(value);
  const guest = row => MCPApp.record(row) && validNode(row.node) && ["qemu", "lxc"].includes(row.type)
    && Number.isInteger(row.vmid) && row.vmid >= 100 && row.vmid <= 999999999;
  const text = value => typeof value === "string" && value.trim() ? value : "Unknown";

  function element(tag, value, className) {
    const node = document.createElement(tag);
    if (value != null) node.textContent = value;
    if (className) node.className = className;
    return node;
  }

  const taskId = /^UPID:([A-Za-z0-9][A-Za-z0-9-]*):[a-f0-9]{8}:[a-f0-9]{8,9}:[a-f0-9]{8}:[a-z0-9._~+@!-]+:[a-z0-9._~+@!-]*:[a-z0-9._~+@!-]+:$/i;

  function validTask(upid, node) {
    return validNode(node) && typeof upid === "string" && upid.startsWith("UPID:") && upid.length <= 512 && taskId.exec(upid)?.[1] === node;
  }

  async function readTask(node, upid) {
    if (!validTask(upid, node)) throw new Error("Invalid task reference.");
    const row = await MCPApp.callTool("proxmox_task_status", { node, upid });
    if (row.node !== node || row.upid !== upid) throw new Error("Task identity changed.");
    if (row.state === "running" && row.status === "running" && row.endtime == null && row.exitstatus == null) return row;
    if (row.status !== "stopped" || !["succeeded", "failed", "warning", "cancelled"].includes(row.state) ||
        typeof row.exitstatus !== "string" || !row.exitstatus.trim() ||
        (row.state === "succeeded") !== (row.exitstatus === "OK")) {
      throw new Error("No verified terminal result.");
    }
    return row;
  }

  function capacity(value, total, suffix) {
    if (!number(total)) return unit(value, suffix);
    return unit(value, suffix) + " of " + unit(total, suffix);
  }

  function meter(label, amount, total) {
    const bar = element("progress");
    bar.setAttribute("aria-label", label);
    bar.max = total;
    bar.value = amount;
    if (amount / total >= .9) bar.dataset.kind = "warn";
    return bar;
  }

  function pager(total, page, size) {
    const start = page * size;
    id("range").textContent = total ? (start + 1) + "–" + Math.min(total, start + size) + " of " + total : "";
    id("previous").disabled = page === 0;
    id("next").disabled = start + size >= total;
    id("previous").hidden = id("next").hidden = total <= size;
    id("pager").hidden = !total;
    return start;
  }

  function note(message = "", kind = "") {
    id("note").dataset.kind = kind;
    id("note").textContent = message;
  }

  function received() {
    id("loading").hidden = true;
    id("panel").hidden = false;
    id("age").textContent = "Received " + new Date().toLocaleTimeString();
    id("refresh").hidden = !MCPApp.supports("serverTools");
    id("readonly").hidden = MCPApp.supports("serverTools");
    note();
    MCPApp.reportSize();
  }

  function connect(name, onResult) {
    const scheme = window.matchMedia("(prefers-color-scheme: dark)");
    const mode = id("mode");
    const fallbackTheme = () => {
      document.documentElement.dataset.theme = scheme.matches ? "dark" : "light";
    };
    fallbackTheme();
    scheme.addEventListener("change", fallbackTheme);
    mode.onclick = async () => {
      mode.disabled = true;
      try {
        if (!await MCPApp.display(mode.dataset.request)) note("The host kept the current view.");
      } catch (error) { note(error.message, "error"); }
      finally { mode.disabled = false; }
    };
    MCPApp.connect({
      name, onResult,
      onFail(error) {
        id("loading").hidden = true;
        note(error.message, "error");
        MCPApp.reportSize();
      },
      onClose() {
        scheme.removeEventListener("change", fallbackTheme);
        for (const control of document.querySelectorAll("button, input, select")) control.disabled = true;
      },
      onContext(ctx, hostName) {
        if (["light", "dark"].includes(ctx.theme)) scheme.removeEventListener("change", fallbackTheme);
        const expanded = ctx.displayMode === "fullscreen";
        mode.dataset.request = expanded ? "inline" : "fullscreen";
        mode.textContent = expanded ? "Exit full screen" : "Expand";
        // dashboard panels have an external fullscreen control
        mode.hidden = hostName === "beaconmcp-dashboard" || !Array.isArray(ctx.availableDisplayModes) ||
          !ctx.availableDisplayModes.includes(mode.dataset.request);
      },
    });
  }

  async function ask(button, prompt) {
    button.disabled = true;
    try {
      if (!await MCPApp.sendMessage(prompt)) throw new Error("The host declined the message.");
      note("Request passed to the host. Check your conversation.");
    } catch (error) { note(error.message, "error"); }
    finally { button.disabled = false; }
  }

  return { id, number, unit, validNode, guest, text, element, capacity, meter, pager, validTask, readTask, note, received, connect, ask };
})();
