(() => {
  "use strict";

  function element(tag, style = "", text) {
    const node = document.createElement(tag);
    if (style) node.className = style;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(label, handler, style = "btn") {
    const node = element("button", style, label);
    node.type = "button";
    node.addEventListener("click", handler);
    return node;
  }

  const statuses = new Map([
    ["pending", "Submitted"], ["running", "Running"], ["ok", "Completed"],
    ["success", "Completed"], ["succeeded", "Completed"], ["partial", "Partial result"],
    ["error", "Failed"], ["failed", "Failed"], ["rejected", "Rejected"],
    ["expired", "Review expired"], ["invalidated", "Review invalidated"],
    ["timeout", "Timed out"], ["cancelled", "Cancelled"], ["warning", "Warning"],
    ["review", "Awaiting review"], ["unavailable", "Review unavailable"],
    ["approved", "Approved, waiting for result"], ["requested", "Requested"],
  ]);
  const outcome = (status) => statuses.get(status) || "Outcome unknown";

  function inspect(value) {
    return JSON.stringify(String(value)).slice(1, -1)
      .replace(/[\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
        (char) => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"));
  }

  function impact(name) {
    if (name === "beaconmcp_self_update") return "This can replace server code and restart BeaconMCP. Your session may be interrupted.";
    if (/^(ssh_run|proxmox_run|.*exec_command)/.test(name)) return "The command runs with the configured account’s privileges. Check every argument.";
    if (/delete|restore|rollback/.test(name)) return "Current data may be removed or replaced. Check the target and your recovery plan.";
    if (/restart|stop|shutdown|power|bulk_action|migrate/.test(name)) return "Check the target and the maintenance window before interrupting services.";
    if (/transfer|file|link|fetch_url/.test(name)) return "This may expose or change files. Check paths, destinations and overwrite options.";
    return "Approval applies to this request only. Check the target and all parameters.";
  }

  async function* frames(body) {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const limit = 4 * 1024 * 1024;
    let pending = "";
    let failed = false;
    let complete = false;
    for await (const chunk of body) {
      pending += decoder.decode(chunk, { stream: true });
      let delimiter;
      while ((delimiter = /\r?\n\r?\n/.exec(pending))) {
        if (delimiter.index > limit) throw new Error("The stream event is too large.");
        const lines = pending.slice(0, delimiter.index).split(/\r?\n/);
        pending = pending.slice(delimiter.index + delimiter[0].length);
        const data = lines.filter((line) => line.startsWith("data:")).map((line) => line.slice(5).trimStart());
        if (!data.length) continue;
        const event = lines.find((line) => line.startsWith("event:"))?.slice(6).trim();
        let value;
        try { value = JSON.parse(data.join("\n")); } catch {}
        if (!event || !value || typeof value !== "object" || Array.isArray(value)) {
          throw new Error("Invalid stream event.");
        }
        // the server can append a title after done or usage after a budget error
        if (complete ? event !== "title_updated" : failed && !["error", "usage_update", "done"].includes(event)) {
          throw new Error("Unexpected event after stream end.");
        }
        if (["error", "aborted", "session_expired"].includes(event)) failed = true;
        if (event === "done") complete = true;
        yield { event, data: value };
      }
      if (pending.length > limit) throw new Error("The stream event is too large.");
    }
    if ((pending + decoder.decode()).trim()) throw new Error("Incomplete stream event.");
  }

  function inline(parent, text) {
    const tokens = /\x60([^\x60\n]+)\x60|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*|~~([^~\n]+)~~|\[([^\]\n]{1,256})\]\((https?:\/\/[^\s)]+)\)/g;
    let offset = 0;
    for (const match of text.matchAll(tokens)) {
      parent.append(text.slice(offset, match.index));
      const [raw, code, strong, emphasis, strike, label, href] = match;
      if (label) {
        try {
          const url = new URL(href);
          if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error();
          const link = element("a", "", label);
          link.href = url.href;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.title = url.hostname;
          parent.append(link);
        } catch { parent.append(raw); }
      } else {
        const tag = code ? "code" : strong ? "strong" : emphasis ? "em" : "s";
        parent.append(element(tag, "", code || strong || emphasis || strike));
      }
      offset = match.index + raw.length;
    }
    parent.append(text.slice(offset));
  }

  function cells(line) {
    return line.trim().replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((v) => v.trim().replace(/\\\|/g, "|"));
  }

  function table(parent, header, dividers, rows) {
    const wrap = element("div", "answer-table");
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Response table");
    wrap.tabIndex = 0;
    const table = element("table");
    for (const [index, row] of [header, ...rows].entries()) {
      if (index < 2) table.append(element(index === 0 ? "thead" : "tbody"));
      const tr = element("tr");
      for (let col = 0; col < header.length; col++) {
        const divider = dividers[col];
        const align = divider.endsWith(":") ? divider.startsWith(":") ? "center" : "right" : "left";
        const cell = element(index === 0 ? "th" : "td");
        cell.style.textAlign = align;
        if (index === 0) cell.scope = "col";
        inline(cell, row[col] || "");
        tr.append(cell);
      }
      table.lastElementChild.append(tr);
    }
    wrap.append(table);
    parent.append(wrap);
  }

  function markdown(target, source) {
    const fragment = document.createDocumentFragment();
    const lines = source.replace(/\r\n?/g, "\n").split("\n");
    let group = null;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) { group = null; continue; }
      if (/^\s*\x60{3}/.test(line)) {
        const block = [];
        while (++i < lines.length && !/^\s*\x60{3}\s*$/.test(lines[i])) block.push(lines[i]);
        const pre = element("pre");
        pre.append(element("code", "", block.join("\n")));
        fragment.append(pre);
        group = null;
        continue;
      }
      if (line.includes("|") && lines[i + 1]?.includes("|")) {
        const header = cells(line);
        const dividers = cells(lines[i + 1]);
        if (header.length <= 32 && dividers.length === header.length && dividers.every((s) => /^:?-{2,}:?$/.test(s))) {
          i++;
          const rows = [];
          while (lines[i + 1]?.includes("|")) rows.push(cells(lines[++i]));
          table(fragment, header, dividers, rows);
          group = null;
          continue;
        }
      }
      const heading = /^#{1,6}\s+(.*)/.exec(line);
      if (heading || /^(---+|\*\*\*+)\s*$/.test(line)) {
        const block = element(heading ? "h3" : "hr");
        if (heading) inline(block, heading[1]);
        fragment.append(block);
        group = null;
        continue;
      }
      const match = /^\s*(?:([-*+])\s+|(\d+)\.\s+|(>)\s?)/.exec(line);
      const tag = !match ? "p" : match[1] ? "ul" : match[2] ? "ol" : "blockquote";
      if (!group || group.localName !== tag) {
        group = element(tag);
        if (tag === "ol") group.start = Number(match[2]) || 1;
        fragment.append(group);
      }
      const item = tag === "ul" || tag === "ol" ? element("li") : group;
      if (group !== item) group.append(item);
      else if (item.hasChildNodes()) item.append(element("br"));
      inline(item, match ? line.slice(match[0].length) : line);
    }
    target.replaceChildren(fragment);
  }

  globalThis.BeaconChat = Object.freeze({ element, button, frames, outcome, inspect, impact, markdown });
})();
