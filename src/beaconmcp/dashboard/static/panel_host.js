(() => {
  "use strict";

  const version = "2026-01-26";
  const bundled = new Map([
    ["cluster_overview_interactive", "ui://beaconmcp/cluster-panel.html"],
    ["proxmox_vm_panel", "ui://beaconmcp/vm-panel.html"],
    ["proxmox_logs_panel", "ui://beaconmcp/logs-panel.html"],
  ]);
  const refused = new Set(["confirmation_required", "role_required", "unauthorized", "bearer_expired", "csrf", "invalid_request"]);
  const matches = (name, uri) => bundled.has(name) && bundled.get(name) === uri;
  const object = (value) => value && typeof value === "object" && !Array.isArray(value);

  function accepts(event, source) {
    const data = event.data;
    return Boolean(source && source === event.source && event.origin === "null" &&
      object(data) && data.jsonrpc === "2.0" && typeof data.method === "string" &&
      (data.id === undefined || Number.isSafeInteger(data.id) || typeof data.id === "string") &&
      (data.params === undefined || object(data.params)));
  }

  function palette() {
    const css = getComputedStyle(document.documentElement);
    const v = (property) => css.getPropertyValue("--" + property).trim();
    return {
      "--color-background-primary": v("bg-elev"),
      "--color-background-secondary": v("bg-soft"),
      "--color-background-tertiary": v("bg-softer"),
      "--color-text-primary": v("fg"),
      "--color-text-secondary": v("fg-mid"),
      "--color-text-tertiary": v("fg-muted"),
      "--color-text-danger": v("danger"),
      "--color-text-success": v("success"),
      "--color-text-warning": v("warn"),
      "--color-border-primary": v("border-strong"),
      "--color-border-secondary": v("border"),
      "--color-ring-primary": v("accent"),
      "--font-sans": v("sans"),
      "--font-mono": v("mono"),
      "--border-radius-sm": v("radius"),
      "--border-radius-md": v("radius"),
    };
  }

  function context(mode, maxHeight) {
    return {
      theme: document.documentElement.dataset.theme === "dark" ? "dark" : "light",
      styles: { variables: palette() },
      displayMode: mode,
      availableDisplayModes: ["inline", "fullscreen"],
      containerDimensions: { maxHeight: mode === "inline" ? maxHeight : window.innerHeight },
      locale: navigator.language,
      timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      platform: "web",
      deviceCapabilities: {
        touch: matchMedia("(pointer: coarse)").matches,
        hover: matchMedia("(hover: hover)").matches,
      },
    };
  }

  function textContent(params) {
    const content = Array.isArray(params.content) ? params.content : [params.content];
    return content.filter((block) => block?.type === "text" && typeof block.text === "string")
      .map((block) => block.text).join("\n").trim();
  }

  function create({ request, draft, changeContext, serverVersion }) {
    const { button, element } = BeaconChat;
    const active = new Set();

    async function relay(name, args) {
      const data = await request("/app/api/mcp/call", "POST", { name, arguments: args });
      if (!object(data.result)) throw new Error("Missing tool result");
      return data.result;
    }

    function mount(parent, tool, uri, result) {
      if (!matches(tool.name, uri)) return;
      const label = tool.name === "proxmox_vm_panel" ? "Guest controls" :
        tool.name === "proxmox_logs_panel" ? "Log viewer" : "Cluster overview";
      const open = button("Open live panel", attach);
      parent.append(open);
      if (result) attach();

      function attach() {
        open.hidden = true;
        const key = Symbol();
        const timeline = parent.closest(".timeline");
        const dialog = element("dialog", "live-panel");
        const header = element("header");
        const title = element("h3", "", label);
        const note = element("p", "panel-note", "Opening panel…");
        note.setAttribute("role", "status");
        const frame = element("iframe");
        frame.title = label;
        frame.setAttribute("sandbox", "allow-scripts");
        frame.referrerPolicy = "no-referrer";
        frame.src = "/app/api/mcp/panel?uri=" + encodeURIComponent(uri);
        let phase = "new";
        let mode = "inline";
        let height = null;
        let inFlight = 0;
        const pending = new Set();
        const expand = button("Expand", () => display(mode === "inline" ? "fullscreen" : "inline"));
        const close = button("Close", () => destroy(true));
        header.append(title, expand, close);
        dialog.setAttribute("aria-label", label);
        dialog.dataset.mode = mode;
        dialog.append(header, note, frame);
        function inlineLimit() {
          if (!timeline) return 640;
          const room = timeline.clientHeight - header.offsetHeight - note.offsetHeight;
          return Math.min(640, Math.max(140, room - 26));
        }
        function fit() {
          frame.style.height = mode === "fullscreen" ? "" : Math.min(height ?? 300, inlineLimit()) + "px";
          place();
        }
        let placed = false;
        function place() {
          if (placed || !timeline || mode !== "inline" || note.textContent || !height || frame.offsetHeight !== inlineLimit()) return;
          placed = true;
          firstLayout.disconnect();
          const view = timeline.getBoundingClientRect();
          const panel = dialog.getBoundingClientRect();
          if (panel.top < view.bottom && panel.bottom > view.top) {
            timeline.scrollTop += panel.top - view.top - (view.height > panel.height ? 12 : 0);
          }
        }
        // the frame can take another layout pass to reach its requested height
        const firstLayout = new ResizeObserver(place);
        firstLayout.observe(frame);
        function sendContext() {
          notify("ui/notifications/host-context-changed", context(mode, inlineLimit()));
        }
        const layout = new ResizeObserver(() => {
          fit();
          sendContext();
        });
        if (timeline) layout.observe(timeline);
        layout.observe(header);
        layout.observe(note);
        const theme = new MutationObserver(sendContext);
        theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
        const timer = setTimeout(() => {
          if (phase !== "ready") {
            phase = "failed";
            note.textContent = "The panel did not connect. Close it and check your session before reopening.";
          }
        }, 12000);

        function post(message) {
          if (dialog.isConnected && phase !== "closed") {
            // an opaque sandbox cannot receive a more specific target origin
            frame.contentWindow?.postMessage({ jsonrpc: "2.0", ...message }, "*");
          }
        }
        function notify(method, params) {
          if (phase === "ready") post({ method, params });
        }
        function display(next) {
          if (!["inline", "fullscreen"].includes(next) || mode === next) return;
          dialog.close();
          mode = next;
          dialog.dataset.mode = mode;
          expand.textContent = mode === "fullscreen" ? "Collapse" : "Expand";
          if (mode === "fullscreen") dialog.showModal();
          else dialog.show();
          expand.focus({ preventScroll: true });
          fit();
          sendContext();
        }
        function destroy(restore) {
          if (phase === "ready") post({ id: "teardown", method: "ui/resource-teardown", params: {} });
          phase = "closed";
          clearTimeout(timer);
          window.removeEventListener("message", receive);
          theme.disconnect();
          layout.disconnect();
          firstLayout.disconnect();
          active.delete(destroy);
          changeContext(key, null);
          dialog.close();
          dialog.remove();
          result = null;
          open.hidden = false;
          if (restore) open.focus();
        }
        async function deliver() {
          clearTimeout(timer);
          note.textContent = "Loading current data…";
          const args = tool.args || {};
          notify("ui/notifications/tool-input", { arguments: args });
          try {
            const payload = result || await relay(tool.name, args);
            notify("ui/notifications/tool-result", payload);
            note.textContent = "";
          } catch {
            note.textContent = "Could not load this panel. Check access and refresh from Operations.";
            notify("ui/notifications/tool-cancelled", { reason: "Refresh failed" });
          }
        }
        async function handle({ id, method, params = {} }) {
          const success = (data) => post({ id, result: data });
          const fail = (message, code = -32602, reason) => post({
            id, error: { code, message, ...(reason ? { data: { reason } } : {}) },
          });
          if (method === "ui/initialize" && phase === "new") {
            if (params.protocolVersion !== version || typeof params.appInfo?.name !== "string" ||
                typeof params.appInfo?.version !== "string" || !object(params.appCapabilities)) {
              note.textContent = "The panel and dashboard could not agree on a protocol version.";
              return fail(note.textContent);
            }
            phase = "negotiated";
            return success({
              protocolVersion: version,
              hostInfo: { name: "beaconmcp-dashboard", version: serverVersion },
              hostCapabilities: {
                serverTools: {},
                updateModelContext: { text: {}, structuredContent: {} },
                message: { text: {} },
              },
              hostContext: context(mode, inlineLimit()),
            });
          }
          if (method === "ping") return success({});
          if (phase !== "ready") return fail("Initialize the panel first.", -32002);
          if (method === "tools/call") {
            const args = params.arguments === undefined ? {} : params.arguments;
            if (typeof params.name !== "string" || !object(args)) return fail("Invalid request.");
            if (inFlight >= 8) return fail("Too many active panel requests.", -32003, "invalid_request");
            inFlight++;
            try {
              success(await relay(params.name, args));
            } catch (error) {
              if (refused.has(error.code)) {
                fail(error.message, -32003, error.code);
              } else {
                fail("No result received. Check the target before retrying.", -32603);
              }
            } finally { inFlight--; }
            return;
          }
          if (method === "ui/request-display-mode") {
            display(params.mode);
            return success({ mode });
          }
          if (method === "ui/message") {
            const text = textContent(params);
            const editor = text && text.length <= 32768 && draft(text);
            if (!editor) return fail("Finish or clear the current draft first.");
            display("inline");
            editor.focus();
            return success({});
          }
          if (method === "ui/update-model-context") {
            const value = { tool: tool.name, text: textContent(params), structured: params.structuredContent ?? null };
            if (JSON.stringify(value).length > 16000) return fail("The panel context is too long.");
            if (value.structured && value.text === JSON.stringify(value.structured)) value.text = "";
            changeContext(key, value.text || value.structured ? value : null);
            return success({});
          }
          fail("Unsupported method.", -32601);
        }
        function receive(event) {
          if (!accepts(event, frame.contentWindow) || !frame.isConnected || phase === "failed") return;
          const { id, method, params } = event.data;
          if (id !== undefined) {
            if (pending.has(id)) return;
            pending.add(id);
            handle(event.data).catch(() => {
              post({ id, error: { code: -32603, message: "Panel request failed." } });
            }).finally(() => pending.delete(id));
          } else if (method === "ui/notifications/initialized" && phase === "negotiated") {
            phase = "ready";
            deliver();
          } else if (method === "ui/notifications/size-changed" && phase === "ready" && Number.isFinite(params?.height)) {
            height = Math.min(640, Math.max(140, Math.ceil(params.height)));
            if (mode === "inline") fit();
          }
        }
        dialog.addEventListener("cancel", (event) => {
          event.preventDefault();
          display("inline");
        });
        active.add(destroy);
        window.addEventListener("message", receive);
        parent.append(dialog);
        dialog.show();
      }
    }

    function closeAll() {
      for (const destroy of [...active]) destroy(false);
    }
    window.addEventListener("pagehide", closeAll);
    return { mount, closeAll };
  }

  globalThis.BeaconPanels = Object.freeze({ accepts, matches, create });
})();
