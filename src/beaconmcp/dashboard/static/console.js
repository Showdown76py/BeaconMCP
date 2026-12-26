(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const page = $("console-view");
  if (!page) return;
  const view = page.dataset.consoleView;
  const status = $("console-status");
  const content = $("console-content");
  const refresh = $("console-refresh");
  const unknown = "Unknown";
  const valid = (n) => typeof n === "number" && Number.isFinite(n) && n >= 0;
  const record = (v) => v && typeof v === "object" && !Array.isArray(v);
  const text = (v) => typeof v === "string" && v.trim() ? v.trim() : unknown;
  const decimal = new Intl.NumberFormat(undefined, {maximumFractionDigits: 1});
  const currency = new Intl.NumberFormat(undefined, {style: "currency", currency: "USD", maximumFractionDigits: 4});
  const number = (v, suffix = "") => valid(v) ? decimal.format(v) + suffix : unknown;
  const usd = (v) => valid(v) ? currency.format(v) : unknown;
  const percent = (v) => number(v, "%");
  const bytes = (v) => valid(v) && v >= 1024 ? number(v / 1024, " GiB") : number(v, " MiB");
  const clock = () => new Date().toLocaleTimeString();
  const when = (v) => valid(v) && v > 0 && v < 8640000000000 ? new Date(v * 1000).toLocaleString() : unknown;
  const elapsed = (n) => !valid(n) ? unknown : n < 60 ? number(n, "s") :
    n < 3600 ? Math.floor(n / 60) + "m " + Math.floor(n % 60) + "s" :
    Math.floor(n / 3600) + "h " + Math.floor((n % 3600) / 60) + "m";
  const uptime = (h) => !valid(h) ? unknown : h < 24 ? number(h, "h") :
    Math.floor(h / 24) + "d " + Math.floor(h % 24) + "h";
  const field = (id) => $(id)?.value || "";
  const matches = (term, ...values) => values.join(" ").toLowerCase().includes(term.trim().toLowerCase());
  let guests = [];
  let tasks = [];
  let lastSnapshot = "";
  let detailEpoch = 0;
  let checkDetail;

  function note(target, value, tone = "") {
    target.textContent = value;
    target.dataset.tone = tone;
  }

  async function request(url, body) {
    const options = {credentials: "same-origin"};
    if (typeof AbortSignal !== "undefined" && AbortSignal.timeout) options.signal = AbortSignal.timeout(40000);
    if (body) {
      options.method = "POST";
      options.headers = {
        "Content-Type": "application/json",
        "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content,
      };
      options.body = JSON.stringify(body);
    }
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) {
      window.location.href = data.error === "bearer_expired" ? "/app/refresh?next=/app/" + view : "/app/login";
    }
    if (!response.ok || !record(data) || data.error) {
      const error = new Error(response.status === 403 ? "restricted" : "unavailable");
      if (response.status === 502 && data?.error === "read_unavailable" && data.message && data.suggestion) {
        error.guidance = data.message + " " + data.suggestion;
      }
      throw error;
    }
    return data;
  }

  async function read(name, args) {
    const {result} = await request("/app/api/mcp/call", {name, arguments: args});
    if (!result || result.isError) throw new Error("unavailable");
    const payload = result.structuredContent ?? (
      result.content?.[0]?.type === "text" ? JSON.parse(result.content[0].text) : null
    );
    if (!record(payload) || "error" in payload) throw new Error("unavailable");
    return payload;
  }

  function stateLabel(value, worker = false) {
    const label = text(value).toLowerCase();
    const badge = document.createElement("span");
    badge.className = "console-state";
    if (["failed", "error", "unreachable"].includes(label)) badge.dataset.state = "error";
    else if (["warning", "unknown", "offline"].includes(label)) badge.dataset.state = "warning";
    else if (worker && ["pending", "running"].includes(label)) badge.dataset.state = "active";
    else if (["online", "running", "succeeded"].includes(label)) badge.dataset.state = "ok";
    badge.textContent = label.charAt(0).toUpperCase() + label.slice(1);
    return badge;
  }

  function action(label, inspect) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "text-action";
    button.textContent = label;
    button.addEventListener("click", inspect);
    return button;
  }

  function rows(id, data, columns, emptyMessage, count) {
    const body = $(id);
    const header = body.closest?.("table")?.tHead?.rows[0];
    const headings = header ? Array.from(header.cells, (cell) => cell.textContent) : [];
    body.replaceChildren();
    if (!data.length) {
      const cell = body.insertRow().insertCell();
      cell.colSpan = count;
      cell.textContent = emptyMessage;
    }
    for (const entry of data) {
      const row = body.insertRow();
      row.setAttribute("role", "row");
      for (const [index, value] of columns(entry).entries()) {
        const cell = row.insertCell();
        cell.setAttribute("role", "cell");
        cell.dataset.label = headings[index] || "";
        if (typeof value === "string") {
          cell.textContent = value;
        } else if (value.meter !== undefined) {
          cell.textContent = value.label;
          const bar = document.createElement("progress");
          bar.max = 100;
          bar.value = value.meter;
          bar.setAttribute("aria-hidden", "true");
          cell.append(bar);
        } else {
          cell.append(value);
        }
      }
    }
  }

  function meter(value, label) {
    return valid(value) && value <= 100 ? {meter: value, label} : label;
  }

  function guestList() {
    const node = field("guest-node");
    const state = field("guest-state");
    const search = field("guest-search");
    const filtered = guests.filter((g) =>
      (!node || g.node === node) &&
      (!state || (state === "other" ? !["running", "stopped"].includes(g.status) : g.status === state)) &&
      matches(search, g.name, g.vmid)
    );
    if ($("guest-count")) $("guest-count").textContent = search || node || state ? filtered.length + " matches" : "";
    rows("guest-rows", filtered, (g) => {
      const label = [text(g.name), valid(g.vmid) ? String(g.vmid) : ""].filter(Boolean).join(" · ");
      const type = g.type === "qemu" ? "VM" : g.type === "lxc" ? "Container" : unknown;
      const inspect = Number.isSafeInteger(g.vmid) && g.vmid > 0 && text(g.node) !== unknown;
      return [
        inspect ? action(label, () => guestDetails(g, label)) : label,
        text(g.node), type, stateLabel(g.status), percent(g.cpu_pct), bytes(g.mem_used_mb),
      ];
    }, guests.length ? "No matching guests. Clear a filter to see more." : "No guests reported.", 6);
  }

  function renderCluster(data) {
    if (!Array.isArray(data.nodes) || !Array.isArray(data.vms)) throw new Error("unavailable");
    const nodes = data.nodes.filter(record);
    guests = data.vms.filter(record);
    const storage = Array.isArray(data.storage) ? data.storage.filter(record) : [];
    const errors = Array.isArray(data.errors) ? data.errors.filter(record) : [];
    const online = nodes.filter((n) => n.status === "online" && !n.error).length;
    const partial = !!data.partial || errors.length || online !== nodes.length || !nodes.length ||
      nodes.length !== data.nodes.length || guests.length !== data.vms.length ||
      !Array.isArray(data.storage) || storage.length !== data.storage.length ||
      nodes.some((n) => !valid(n.cpu) || !valid(n.mem_used_gb) || !valid(n.mem_total_gb) || !n.mem_total_gb) ||
      storage.some((s) => s.error || !valid(s.total_gb) || s.total_gb === 0 || !valid(s.used_gb));
    $("nodes-online").textContent = nodes.length ? online + " / " + nodes.length : unknown;
    $("guests-reported").textContent = !guests.length && partial ? unknown : String(guests.length);
    $("guests-running").textContent = !guests.length && partial || guests.some((g) => !g.status) ?
      unknown : String(guests.filter((g) => g.status === "running").length);
    if ($("issues")) {
      const failed = [...new Set(errors.map((e) => text(e.node) + " (" + text(e.type) + ")"))];
      $("issues").hidden = !failed.length;
      $("issues").textContent = failed.length ? "Unavailable readings from " + failed.join(", ") + "." : "";
    }
    rows("node-rows", nodes, (n) => {
      const up = n.status === "online" && !n.error;
      const hasMemory = up && valid(n.mem_used_gb) && valid(n.mem_total_gb) && n.mem_total_gb > 0;
      const ram = hasMemory ? meter(n.mem_used_gb / n.mem_total_gb * 100,
        number(n.mem_used_gb) + " / " + number(n.mem_total_gb, " GiB")) : unknown;
      return [text(n.name), stateLabel(n.error && n.status === "online" ? "unknown" : n.status),
        up ? meter(n.cpu, percent(n.cpu)) : unknown, ram, up ? uptime(n.uptime_h) : unknown];
    }, "No nodes reported.", 5);
    guestList();
    rows("storage-rows", storage, (s) => {
      const measured = !s.error && valid(s.used_gb) && valid(s.total_gb) && s.total_gb > 0;
      return [
        s.error ? "Unavailable" : text(s.name), text(s.node),
        measured ? number(s.used_gb) + " / " + number(s.total_gb, " GiB") : unknown,
        measured ? meter(s.usage_pct, percent(s.usage_pct)) : unknown,
      ];
    }, "No storage measurements reported.", 4);
    return partial ? "Partial inventory. Counts cover reported guests only." : "Cluster snapshot.";
  }

  function renderUsage(data) {
    if (!record(data) || !valid(data.spent_5h_usd) || !valid(data.spent_week_usd)) throw new Error("unavailable");
    for (const [period, spent, limit] of [
      ["5h", data.spent_5h_usd, data.limit_5h_usd],
      ["week", data.spent_week_usd, data.limit_week_usd],
    ]) {
      $("spent-" + period).textContent = usd(spent);
      $("limit-" + period).textContent = limit === 0 ? "No cap reported" : usd(limit);
      const bar = $("budget-" + period);
      let label = "";
      if (valid(limit) && limit > 0) {
        label = spent >= limit ? "Reported limit reached." : percent(spent / limit * 100) + " of reported limit used.";
        if (bar) {
          bar.max = limit;
          bar.value = spent;
          bar.hidden = false;
        }
      } else if (bar) bar.hidden = true;
      if (period === "5h" && when(data.session_5h_reset_at) !== unknown) {
        label += " Window closes " + when(data.session_5h_reset_at) + ".";
      }
      $("usage-" + period + "-note").textContent = label;
    }
    return "Usage report loaded.";
  }

  const taskNames = new Map([
    ["qmstart", "Start VM"], ["qmstop", "Stop VM"], ["qmshutdown", "Shut down VM"],
    ["qmreboot", "Reboot VM"], ["qmigrate", "Migrate VM"], ["vzdump", "Backup"],
    ["vzstart", "Start container"], ["vzstop", "Stop container"], ["vzshutdown", "Shut down container"],
  ]);
  const taskName = (t) => taskNames.get(t.type) || text(t.type);
  const taskState = (t) => ["pending", "running", "failed", "warning", "succeeded", "cancelled"].includes(t.state) ? t.state : "unknown";
  const duration = (t) => valid(t.starttime) && valid(t.endtime) ? elapsed(t.endtime - t.starttime) : unknown;

  function taskList() {
    const state = field("task-state");
    const search = field("task-search");
    const filtered = tasks.filter((t) => {
      const value = taskState(t);
      const active = state === "active" && ["pending", "running"].includes(value);
      const attention = state === "attention" && ["failed", "unknown", "warning"].includes(value);
      return (!state || active || attention || value === state) && matches(search, t.node, t.type, t.id, taskName(t), t.upid);
    });
    $("task-count").textContent = filtered.length === 1 ? "1 task" : filtered.length + " tasks";
    rows("task-rows", filtered, (t) => [
      action(taskName(t), () => taskDetails(t)), t.node, String(t.id || "—"), stateLabel(taskState(t), true),
      when(t.starttime), duration(t),
    ], tasks.length ? "No matching tasks." : "No tasks reported.", 6);
  }

  const received = new Map();
  async function operations() {
    const sources = [];
    if (page.dataset.proxmox === "yes") sources.push("tasks");
    if (page.dataset.ssh === "yes") sources.push("sessions");
    const results = await Promise.all(sources.map(async (source) => {
      const isTask = source === "tasks";
      const label = $(isTask ? "task-note" : "session-note");
      try {
        const data = await request("/app/api/inspect", {view: source});
        let missing = [];
        if (isTask) {
          if (!record(data.tasks) || !Object.keys(data.tasks).length) throw new Error("unavailable");
          const all = [];
          for (const [node, group] of Object.entries(data.tasks)) {
            if (!Array.isArray(group)) { missing.push(node); continue; }
            for (const item of group) {
              if (!record(item) || item.error || item.node !== node || !item.upid) missing.push(node);
              else all.push(item);
            }
          }
          tasks = all.sort((a, b) => (b.starttime || 0) - (a.starttime || 0));
          taskList();
        } else {
          if (!Array.isArray(data.sessions) || !data.sessions.every(record)) throw new Error("unavailable");
          rows("session-rows", data.sessions, (s) => [text(s.host), stateLabel(s.status, true), elapsed(s.elapsed_s)],
            "No active or recent sessions for this client.", 3);
        }
        received.set(source, clock());
        label.textContent = missing.length ? "History incomplete for " + [...new Set(missing)].join(", ") + "." : "";
        return missing.length ? "partial" : "loaded";
      } catch (error) {
        const previous = received.get(source);
        const reason = error.message === "restricted" ? "Access restricted." : "Data unavailable.";
        label.textContent = reason + (previous ? " Showing the previous snapshot from " + previous + "." : " Try Refresh.");
        return "failed";
      }
    }));
    content.hidden = false;
    const failed = results.every((outcome) => outcome === "failed");
    const partial = results.some((outcome) => outcome !== "loaded");
    if (failed) note(status, "No new data. Check each source below.", "error");
    else note(status, (partial ? "Partial history. " : "") + "Checked " + clock() + ".", partial ? "partial" : "");
  }

  function details(title, context, inspect) {
    const dialog = $("detail");
    const values = $("detail-values");
    $("detail-title").textContent = title;
    $("detail-context").textContent = context;
    values.replaceChildren();
    dialog.showModal();
    checkDetail = async () => {
      const epoch = ++detailEpoch;
      const label = $("detail-status");
      const button = $("detail-refresh");
      button.disabled = true;
      note(label, "Checking…");
      try {
        const fields = await inspect();
        if (epoch !== detailEpoch) return;
        values.replaceChildren();
        for (const [key, value] of fields) {
          const dt = document.createElement("dt");
          const dd = document.createElement("dd");
          dt.textContent = key;
          dd.textContent = value;
          values.append(dt, dd);
        }
        note(label, "Received " + clock() + ".");
      } catch (error) {
        if (epoch !== detailEpoch) return;
        values.replaceChildren();
        note(label, error.message === "restricted" ? "Read restricted. Check your permissions and the server policy." :
          "State unknown. Verify the target and check again.", "error");
      } finally {
        if (epoch === detailEpoch) button.disabled = false;
      }
    };
    checkDetail();
  }

  function guestDetails(guest, label) {
    const {node, vmid} = guest;
    details(label, text(node) + " · " + text(guest.type), async () => {
      const g = await read("proxmox_vm_panel", {node, vmid});
      if (g.node !== node || g.vmid !== vmid || g.type !== guest.type) throw new Error("mismatch");
      return [
        ["Guest", text(g.name)], ["State", text(g.status)], ["Uptime", uptime(g.uptime_h)],
        ["CPU", percent(g.cpu_pct)], ["Processors", number(g.cpus)],
        ["Memory used", bytes(g.mem_used_mb)], ["Memory limit", bytes(g.mem_max_mb)],
        ["Disk used", number(g.disk_used_gb, " GiB")], ["Disk capacity", number(g.disk_max_gb, " GiB")],
      ];
    });
  }

  function taskDetails(task) {
    const {node, upid} = task;
    details(task.type ? taskName(task) : "Task status", node + " · " + upid, async () => {
      const result = await read("proxmox_task_status", {node, upid});
      if (result.upid !== upid || result.node !== node) throw new Error("mismatch");
      const fields = [
        ["State", taskState(result)], ["Task", taskName(result)], ["Guest ID", String(result.id || "—")],
        ["Started", when(result.starttime)], ["Ended", when(result.endtime)], ["Duration", duration(result)],
      ];
      if (result.exitstatus) fields.push(["Exit status", text(result.exitstatus)]);
      return fields;
    });
  }

  async function load() {
    refresh.disabled = true;
    note(status, "Loading latest readings…");
    try {
      if (view === "operations") return await operations();
      let summary;
      if (view === "overview") {
        summary = renderCluster(await read("cluster_overview", {include_storage: true}));
      } else {
        const payload = await request("/app/api/usage");
        if (payload.tracking === false) {
          content.hidden = true;
          note(status, "Usage tracking is off.");
          return;
        }
        summary = renderUsage(payload.usage);
      }
      lastSnapshot = clock();
      content.hidden = false;
      note(status, summary + " Received " + lastSnapshot + ".", summary.startsWith("Partial") ? "partial" : "");
    } catch (error) {
      const message = error.message === "restricted" ? "Read restricted. Check the server policy." :
        view === "overview" ? "Cluster data unavailable." : "Usage data unavailable.";
      note(status, message + (lastSnapshot ? " Showing the previous snapshot from " + lastSnapshot + "." :
        " Use Refresh to try again."), "error");
    } finally {
      refresh.disabled = false;
    }
  }

  // keep native table semantics when narrow screens reflow rows with grid
  for (const table of document.querySelectorAll?.(".console-table") || []) {
    table.setAttribute("role", "table");
    table.tHead.setAttribute("role", "rowgroup");
    table.tBodies[0].setAttribute("role", "rowgroup");
    table.tHead.rows[0].setAttribute("role", "row");
    for (const heading of table.tHead.rows[0].cells) heading.setAttribute("role", "columnheader");
  }
  $("guest-search")?.addEventListener("input", guestList);
  $("guest-node")?.addEventListener("change", guestList);
  $("guest-state")?.addEventListener("change", guestList);
  $("task-search")?.addEventListener("input", taskList);
  $("task-state")?.addEventListener("change", taskList);
  $("detail-refresh")?.addEventListener("click", () => checkDetail());
  $("detail")?.addEventListener("close", () => { detailEpoch++; });
  if ($("track-form") && window.location.hash) {
    const params = new URLSearchParams(window.location.hash.slice(1));
    const node = params.get("node");
    const upid = params.get("task") || "";
    const known = Array.from($("track-node").options).some((entry) => entry.value === node);
    const format = /^UPID:[a-z0-9-]+:[a-f0-9]{8}:[a-f0-9]{8,9}:[a-f0-9]{8}:[a-z0-9._~+@!-]+:[a-z0-9._~+@!-]*:[a-z0-9._~+@!-]+:$/i;
    if (known && upid.length <= 512 && upid.startsWith("UPID:" + node + ":") && format.test(upid)) {
      $("track-node").value = node;
      $("track-upid").value = upid;
      $("track-panel").open = true;
      $("track-check").focus();
    }
  }
  $("track-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    taskDetails({node: field("track-node"), upid: field("track-upid").trim()});
  });
  for (const button of document.querySelectorAll?.("[data-device]") || []) {
    button.addEventListener("click", async () => {
      button.disabled = true;
      const output = button.parentElement.querySelector("output");
      note(output, "Checking…");
      try {
        const data = await request("/app/api/inspect", {view: "power", device: button.dataset.device});
        const state = {poweringon: "powering on", poweringoff: "powering off"}[data.power] || text(data.power);
        const reading = "Power " + state + " · " + clock();
        if (data.status === "warning") {
          note(output, reading + ". " + data.message + " " + data.suggestion, "warning");
        } else {
          note(output, reading);
        }
      } catch (error) {
        const reason = error.message === "restricted" ? "Read restricted." : error.guidance || "Check the controller.";
        note(output, "Power unknown. " + reason, "error");
      } finally {
        button.disabled = false;
      }
    });
  }
  if (refresh) {
    refresh.addEventListener("click", load);
    load();
  }
})();
