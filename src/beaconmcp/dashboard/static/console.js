// Read-only console snapshots. Never execute a tool selected by a response.
(function () {
  "use strict";
  const page = document.getElementById("console-view");
  if (!page) return;

  const $ = (id) => document.getElementById(id);
  const status = $("console-status");
  const content = $("console-content");
  const refresh = $("console-refresh");
  const overview = page.dataset.consoleView === "overview";
  let lastSnapshot = null;

  const text = (value) => typeof value === "string" && value.trim() ? value : "Unknown";
  const finite = (value) => typeof value === "number" && Number.isFinite(value) && value >= 0;
  const number = (value) => finite(value) ? new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(value) : "Unknown";
  const usd = (value) => finite(value) ? new Intl.NumberFormat(undefined, { style: "currency", currency: "USD", maximumFractionDigits: 4 }).format(value) : "Unknown";

  function stateLabel(value) {
    const label = text(value);
    const badge = document.createElement("span");
    badge.className = "console-state";
    badge.dataset.state = ["online", "running"].includes(label) ? "ok" :
      ["unreachable", "unknown", "Unknown"].includes(label) ? "unknown" : "neutral";
    badge.textContent = label.charAt(0).toUpperCase() + label.slice(1);
    return badge;
  }

  function rows(id, data, columns, emptyMessage) {
    const body = $(id);
    body.replaceChildren();
    if (!data.length) {
      const row = body.insertRow();
      const cell = row.insertCell();
      cell.colSpan = 4;
      cell.textContent = emptyMessage;
      return;
    }
    for (const entry of data) {
      const row = body.insertRow();
      for (const value of columns(entry)) {
        const cell = row.insertCell();
        if (typeof value === "string") cell.textContent = value;
        else cell.append(value);
      }
    }
  }

  function renderCluster(data) {
    if (!data || !Array.isArray(data.nodes) || !Array.isArray(data.vms)) {
      throw new Error("Cluster snapshot was not available.");
    }
    const nodes = data.nodes.filter((n) => n && typeof n === "object");
    const guests = data.vms.filter((v) => v && typeof v === "object");
    const storage = Array.isArray(data.storage) ? data.storage.filter((s) => s && typeof s === "object") : [];
    $("nodes-online").textContent = nodes.length ? `${nodes.filter((n) => n.status === "online").length} / ${nodes.length}` : "Unknown";
    $("guests-reported").textContent = String(guests.length);
    $("guests-running").textContent = String(guests.filter((v) => v.status === "running").length);

    rows("node-rows", nodes, (n) => {
      const online = n.status === "online" && !n.error;
      const cpu = online && finite(n.cpu) ? `${number(n.cpu)}%` : "Unknown";
      const mem = online && finite(n.mem_used_gb) && finite(n.mem_total_gb) && n.mem_total_gb > 0
        ? `${number(n.mem_used_gb)} / ${number(n.mem_total_gb)} GB` : "Unknown";
      return [text(n.name), stateLabel(n.status), cpu, mem];
    }, "No nodes reported.");

    rows("guest-rows", guests, (v) => [
      [finite(v.vmid) ? String(v.vmid) : "", text(v.name)].filter(Boolean).join(" · "),
      text(v.node), text(v.type), stateLabel(v.status),
    ], "No guests reported.");

    rows("storage-rows", storage, (s) => {
      const measured = !s.error && finite(s.used_gb) && finite(s.total_gb) && s.total_gb > 0;
      return [
        s.error ? "Unavailable" : text(s.name),
        text(s.node),
        measured ? `${number(s.used_gb)} / ${number(s.total_gb)} GB` : "Unknown",
        measured && finite(s.usage_pct) ? `${number(s.usage_pct)}%` : "Unknown",
      ];
    }, "No storage measurements reported.");

    const incomplete = nodes.some((n) => n.status !== "online" || n.error) || storage.some((s) => s.error || !finite(s.total_gb) || s.total_gb === 0);
    return incomplete || !nodes.length
      ? "Partial or unavailable measurements. Counts only reflect the returned data."
      : "Snapshot loaded. Guest and storage counts may be incomplete.";
  }

  function renderUsage(data) {
    if (!data || typeof data !== "object" || !finite(data.spent_5h_usd) || !finite(data.spent_week_usd)) {
      throw new Error("Usage snapshot was not available.");
    }
    for (const [window, spent, limit] of [
      ["5h", data.spent_5h_usd, data.limit_5h_usd],
      ["week", data.spent_week_usd, data.limit_week_usd],
    ]) {
      $(`spent-${window}`).textContent = usd(spent);
      $(`limit-${window}`).textContent = limit === 0 ? "No cap reported" : usd(limit);
      let note = "";
      if (finite(limit) && limit > 0) note = spent >= limit ? "Reported limit reached." : `${number(spent / limit * 100)}% of reported limit used.`;
      if (window === "5h" && finite(data.session_5h_reset_at) && data.session_5h_reset_at > 0) {
        note += (note ? " " : "") + "Reset: " + new Date(data.session_5h_reset_at * 1000).toLocaleString() + ".";
      }
      $(`usage-${window}-note`).textContent = note;
    }
    return "Usage report loaded.";
  }

  async function load() {
    refresh.disabled = true;
    status.textContent = "Loading latest snapshot…";
    try {
      const opts = { credentials: "same-origin" };
      if (overview) {
        opts.method = "POST";
        opts.headers = {
          "Content-Type": "application/json",
          "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content,
        };
        opts.body = JSON.stringify({ name: "cluster_overview", arguments: { include_storage: true } });
      }
      const res = await fetch(overview ? "/app/api/mcp/call" : "/app/api/usage", opts);
      const payload = await res.json().catch(() => ({}));
      if (res.status === 401) {
        window.location.href = payload.error === "bearer_expired"
          ? `/app/refresh?next=/app/${overview ? "overview" : "usage"}` : "/app/login";
        return;
      }
      if (!res.ok) throw new Error("Snapshot unavailable.");
      let description;
      if (overview) {
        const wire = payload.result;
        if (!wire || wire.isError) throw new Error("Cluster snapshot unavailable.");
        const data = wire.structuredContent ?? (
          wire.content?.[0]?.type === "text" ? JSON.parse(wire.content[0].text) : null
        );
        if (!data || data.error) throw new Error("Cluster snapshot unavailable.");
        description = renderCluster(data);
      } else {
        description = renderUsage(payload.usage);
      }
      lastSnapshot = new Date();
      content.hidden = false;
      status.textContent = description + " Received " + lastSnapshot.toLocaleTimeString() + ".";
    } catch (_) {
      const message = overview
        ? "Cluster data unavailable. Proxmox may be disabled, unreachable, or restricted for your client."
        : "Usage data unavailable.";
      status.textContent = message + (lastSnapshot ? " Showing the previous snapshot from " + lastSnapshot.toLocaleTimeString() + "." : " Use Refresh to try again.");
    } finally {
      refresh.disabled = false;
    }
  }

  refresh.addEventListener("click", load);
  load();
})();
