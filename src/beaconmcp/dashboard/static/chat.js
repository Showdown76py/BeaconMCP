(() => {
  "use strict";

  const { element, button, frames, outcome, inspect, impact, markdown } = BeaconChat;
  const $ = (id) => document.getElementById(id);
  const root = document.querySelector(".chat-root");
  const input = $("composer-input");
  const thread = $("thread");
  const timeline = $("timeline");
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const context = new Map();
  const drafts = new Map();
  const labels = new Map([
    ["gemini-3.6-flash", "Gemini 3.6 Flash"],
    ["gemini-3.5-flash-lite", "Gemini 3.5 Flash-Lite"],
    ["gemini-3.1-pro-preview", "Gemini 3.1 Pro Preview"],
  ]);
  let active = null;
  let model = root.dataset.defaultModel;
  let effort = root.dataset.defaultEffort;
  let search = false;
  let running = null;
  let review = null;
  let historyRows = [];
  let editing = null;

  const messages = new Map([
    ["confirmation_required", "This tool requires a separate confirmation. Ask the assistant to review it."],
    ["role_required", "Your access level does not allow this action."],
    ["unauthorized", "Sign in again to continue."],
    ["bearer_expired", "Renew your session to continue."],
    ["csrf", "The page expired. Reload it before trying again."],
    ["turn_in_progress", "There is an active reply. Wait for it to finish or stop it first."],
    ["not_found", "This item is no longer available."],
    ["invalid_request", "Check the request and its parameters."],
    ["chat_disabled", "The assistant is disabled. Check the server settings."],
  ]);
  function problem(code) {
    return Object.assign(new Error(messages.get(code) || "The server did not confirm the request."), { code });
  }

  async function send(path, method, data, signal) {
    const headers = { Accept: path.endsWith("/stream") ? "text/event-stream" : "application/json" };
    if (method !== "GET") headers["X-CSRF-Token"] = csrf;
    if (data !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method, signal, headers, body: JSON.stringify(data), credentials: "same-origin", redirect: "error",
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw problem(body?.error || "unavailable");
    }
    return response;
  }

  async function request(path, method = "GET", data, signal) {
    const response = await send(path, method, data, signal);
    return response.status === 204 ? null : response.json();
  }

  function alertUser(message, code) {
    const alert = $("chat-error");
    alert.replaceChildren(message || "");
    alert.hidden = !message;
    if (["bearer_expired", "unauthorized", "session_expired"].includes(code)) {
      const link = element("a", "", "Renew session");
      link.href = "/app/refresh?next=/app/chat";
      alert.append(" ", link);
    }
  }

  function status(text) {
    $("chat-status").textContent = text;
  }

  function controls() {
    const busy = Boolean(running);
    for (const id of ["open-history", "new-chat", "open-options"]) $(id).disabled = busy;
    $("composer-send").hidden = busy;
    $("composer-send").disabled = busy || !input.value.trim();
    $("stop-turn").hidden = !busy;
    $("model-label").textContent = (labels.get(model) || model) + " · " + effort + (search ? " · Search on" : "");
    $("open-options").setAttribute("aria-label", "Assistant settings, " + $("model-label").textContent);
  }

  function resize() {
    input.style.height = "auto";
    input.style.height = input.scrollHeight + "px";
    controls();
  }

  function draft(text) {
    if (running || input.value.trim()) return false;
    input.value = text;
    resize();
    input.focus();
    return input;
  }

  function changeContext(id, value) {
    context.delete(id);
    if (value) context.set(id, value);
    if (context.size > 8) context.delete(context.keys().next().value);
    $("context").hidden = !context.size;
  }
  function clearContext() {
    context.clear();
    $("context").hidden = true;
  }
  const panels = BeaconPanels.create({ request, draft, changeContext, serverVersion: root.dataset.version });
  $("clear-context").onclick = clearContext;
  $("review-context").onclick = () => {
    $("context-preview").textContent = JSON.stringify([...context.values()], null, 2);
    $("context-review").showModal();
  };

  function moveToEnd() {
    timeline.scrollTop = timeline.scrollHeight;
  }

  function updateTitle() {
    $("conv-title").textContent = active?.title || "New chat";
  }

  function showMessage(role, displayModel) {
    $("chat-start").hidden = true;
    $("messages").hidden = false;
    const row = element("article", "message " + role);
    const heading = element("header");
    heading.append(element("strong", "", role === "user" ? "You" : labels.get(displayModel) || displayModel || "Assistant"));
    row.append(heading);
    thread.append(row);
    return row;
  }

  function copyAction(row, content) {
    if (!content || !navigator.clipboard?.writeText) return;
    const copy = button("Copy", async () => {
      try {
        await navigator.clipboard.writeText(content);
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy failed";
      }
      setTimeout(() => { copy.textContent = "Copy"; }, 1800);
    }, "text-action");
    row.firstElementChild.append(copy);
  }

  function renderTool(row, tool) {
    const details = element("details", "tool-event");
    const summary = element("summary");
    const state = element("span", "tool-state");
    summary.append(element("code", "", tool.name), state);
    details.append(summary);
    if (tool.args && Object.keys(tool.args).length) {
      details.append(element("pre", "", JSON.stringify(tool.args, null, 2)));
    }
    row.append(details);
    function change(next) {
      details.dataset.state = next;
      state.textContent = outcome(next);
    }
    function finish(data) {
      change(data.status);
      if (Number.isFinite(data.duration_ms)) state.title = data.duration_ms + " ms";
      if (data.preview) details.append(element("pre", "", data.preview));
      if (data.task?.node && data.task.upid) {
        const link = element("a", "task-link", "Check task on " + data.task.node);
        link.href = "/app/operations#" + new URLSearchParams({node: data.task.node, task: data.task.upid});
        row.append(link);
      }
      const uri = data.ui?.resourceUri || data.ui_resource_uri;
      if (uri) panels.mount(row, tool, uri, data.ui?.result);
    }
    change("requested");
    return { change, finish };
  }

  function summary(row, text) {
    const details = element("details", "thoughts");
    details.append(element("summary", "", "Model summary"), element("p", "", text));
    row.append(details);
    return details.lastElementChild;
  }

  function showSaved(data, discarded = false) {
    const current = active?.id ?? null;
    const next = data?.conversation?.id ?? null;
    if (current !== next) {
      drafts.delete(current);
      if (!discarded && input.value.trim()) drafts.set(current, input.value);
      input.value = drafts.get(next) || "";
      drafts.delete(next);
    } else if (!data) input.value = "";
    panels.closeAll();
    clearContext();
    thread.replaceChildren();
    active = data?.conversation || null;
    model = active?.model || root.dataset.defaultModel;
    effort = active?.thinking_effort || root.dataset.defaultEffort;
    search = false;
    updateTitle();
    $("messages").hidden = true;
    $("chat-start").hidden = false;
    for (const item of data?.messages || []) {
      const row = showMessage(item.role, item.model);
      if (item.thinking_summary) summary(row, item.thinking_summary);
      for (const tool of item.tool_calls || []) renderTool(row, tool).finish(tool);
      if (item.content) {
        const body = element("div", "prose");
        if (item.role === "user") body.textContent = item.content;
        else markdown(body, item.content);
        row.append(body);
        copyAction(row, item.content);
      }
      if (item.status && item.status !== "complete") {
        row.append(element("p", "interrupted", "Reply interrupted. Check Operations before retrying."));
      }
    }
    alertUser("");
    status(input.value ? "Restored your unsent draft." : "");
    resize();
    moveToEnd();
    input.focus({ preventScroll: true });
  }

  for (const close of document.querySelectorAll("[data-dismiss]")) {
    close.onclick = () => close.closest("dialog").close();
  }
  for (const item of document.querySelectorAll("[data-prompt]")) {
    item.onclick = () => {
      if (!draft(item.dataset.prompt)) input.focus();
    };
  }
  $("new-chat").onclick = () => showSaved(null);
  const conversationPath = (id) => "/app/api/conversations/" + encodeURIComponent(id);

  function renderHistory() {
    const list = $("conv-list");
    list.replaceChildren();
    const filter = $("find-chat").value.trim().toLocaleLowerCase();
    for (const row of historyRows) {
      const title = row.title || "New chat";
      if (!title.toLocaleLowerCase().includes(filter)) continue;
      const item = element("li");
      const open = button(title, async () => {
        open.disabled = true;
        try {
          const chat = await request(conversationPath(row.id));
          if (!$("history").open || !open.isConnected) return;
          $("history").close();
          showSaved(chat);
        } catch { $("history-info").textContent = "Unable to open this conversation."; }
        finally { open.disabled = false; }
      }, "history-link");
      const time = new Date(row.updated_at * 1000);
      open.append(element("small", "", time.toLocaleString([], { dateStyle: "medium", timeStyle: "short" })));
      if (active?.id === row.id) open.setAttribute("aria-current", "true");
      const edit = button("Edit", () => {
        editing = row;
        $("rename").value = row.title || "";
        $("edit-error").textContent = "";
        $("edit-chat").showModal();
      });
      edit.setAttribute("aria-label", "Edit " + title);
      item.append(open, edit);
      list.append(item);
    }
    $("history-info").textContent = list.childElementCount ? "" : filter ? "No matching titles." : "No conversations yet.";
  }

  async function loadHistory() {
    $("history-info").textContent = "Loading conversations…";
    $("conv-list").replaceChildren();
    historyRows = [];
    try {
      const data = await request("/app/api/conversations");
      historyRows = data.conversations;
      renderHistory();
    } catch { $("history-info").textContent = "Could not load history. Check your connection or sign in again."; }
  }
  $("open-history").onclick = () => {
    $("find-chat").value = "";
    $("history").showModal();
    loadHistory();
  };
  $("find-chat").oninput = renderHistory;
  $("edit-form").onsubmit = async (event) => {
    event.preventDefault();
    const title = $("rename").value.trim();
    if (!title) { $("edit-error").textContent = "Enter a title."; return; }
    const row = editing;
    const save = event.currentTarget.querySelector(".btn-primary");
    save.disabled = true;
    try {
      const data = await request(conversationPath(row.id), "PATCH", { title });
      if (active?.id === row.id) { active = data.conversation; updateTitle(); }
      if (editing === row) $("edit-chat").close();
      await loadHistory();
    } catch { $("edit-error").textContent = "The title was not saved."; }
    finally { save.disabled = false; }
  };
  $("delete-chat").onclick = () => {
    $("delete-error").textContent = "";
    $("delete-name").textContent = editing.title || "New chat";
    $("delete-review").showModal();
  };
  $("confirm-delete").onclick = async () => {
    const row = editing;
    $("confirm-delete").disabled = true;
    try {
      await request(conversationPath(row.id), "DELETE");
      if (editing === row) {
        $("delete-review").close();
        $("edit-chat").close();
      }
      drafts.delete(row.id);
      if (active?.id === row.id) showSaved(null, true);
      await loadHistory();
    } catch (error) {
      $("delete-error").textContent = messages.get(error.code) || "Could not confirm deletion. Refresh history.";
    } finally { $("confirm-delete").disabled = false; }
  };

  $("open-options").onclick = () => {
    $("model").value = model;
    $("effort").value = effort;
    $("allow-search").checked = search;
    $("options-error").textContent = "";
    $("options").showModal();
  };
  $("options-form").onsubmit = async (event) => {
    event.preventDefault();
    const next = { model: $("model").value, effort: $("effort").value };
    const save = event.currentTarget.querySelector(".btn-primary");
    save.disabled = true;
    try {
      if (active) {
        const updated = await request(conversationPath(active.id), "PATCH", next);
        if (!updated.conversation || updated.conversation.id !== active?.id) return;
        active = updated.conversation;
      }
      model = next.model;
      effort = next.effort;
      search = $("allow-search").checked;
      controls();
      $("options").close();
    } catch { $("options-error").textContent = "Settings were not saved. Check your session."; }
    finally { save.disabled = false; }
  };

  function usage(data) {
    const money = (value) => Number.isFinite(value) ? "$" + value.toFixed(4) : "Unknown";
    const facts = $("usage-facts");
    facts.replaceChildren();
    if (!Number.isFinite(data?.spent_5h_usd) || !Number.isFinite(data?.spent_week_usd)) {
      $("open-usage").textContent = "Usage & cost";
      $("open-usage").removeAttribute("aria-label");
      $("usage-time").textContent = "No usage measurements available.";
      return;
    }
    for (const [label, period] of [["Five hours", "5h"], ["Rolling week", "week"]]) {
      const spent = money(data["spent_" + period + "_usd"]);
      const cap = data["limit_" + period + "_usd"];
      facts.append(element("dt", "", label), element("dd", "", spent + (cap === 0 ? " · No cap" : " of " + money(cap))));
    }
    if (data.session_5h_reset_at) {
      const reset = new Date(data.session_5h_reset_at * 1000).toLocaleString();
      facts.append(element("dt", "", "Window ends"), element("dd", "", reset));
    }
    $("usage-time").textContent = "Updated " + new Date().toLocaleTimeString();
    $("open-usage").textContent = "5h · " + money(data.spent_5h_usd);
    $("open-usage").setAttribute("aria-label", $("open-usage").textContent + ", usage and cost");
  }
  async function loadUsage() {
    $("refresh-usage").disabled = true;
    try {
      const data = await request("/app/api/usage");
      usage(data.tracking ? data.usage : null);
    } catch {
      $("usage-time").textContent = "Refresh failed. Displayed measurements may be stale.";
    } finally { $("refresh-usage").disabled = false; }
  }
  $("open-usage").onclick = () => { $("chat-usage").showModal(); loadUsage(); };
  $("refresh-usage").onclick = loadUsage;

  function finishReview(entry) {
    if (!review || (entry && entry !== review)) return;
    clearInterval(review.timer);
    review = null;
    $("action-review").close();
  }

  function showReview(data, tool) {
    const fields = [data.id, data.approval_id, data.name, data.question];
    if (review || fields.some(value => typeof value !== "string" || !value.trim()) ||
        !data.args || typeof data.args !== "object" || Array.isArray(data.args) ||
        !Number.isFinite(data.expires_in) || data.expires_in <= 0) {
      tool.change("unavailable");
      status("No valid review request. The operation has not been approved.");
      return;
    }
    const current = {
      approval: data.approval_id, id: data.id, tool, busy: false,
      deadline: performance.now() + data.expires_in * 1000,
    };
    review = current;
    tool.change("review");
    $("review-question").textContent = data.question;
    $("review-impact").textContent = impact(data.name);
    $("review-tool").textContent = data.name;
    $("review-arguments").textContent = JSON.stringify(data.args, null, 2)
      .replace(/[\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, inspect);
    $("review-error").textContent = "";
    $("approve").disabled = false;
    $("reject").disabled = false;
    function tick() {
      const remaining = Math.ceil((current.deadline - performance.now()) / 1000);
      $("review-time").textContent = "Expires in " + Math.max(remaining, 0) + "s";
      if (remaining <= 0) {
        current.tool.change(current.busy ? "unknown" : "expired");
        status("Review window closed. Waiting for the server…");
        finishReview(current);
      }
    }
    current.timer = setInterval(tick, 500);
    tick();
    status("Review the pending action.");
    const dialog = $("action-review");
    dialog.showModal();
    if (dialog.scrollHeight > dialog.clientHeight) {
      // start at the question when the decision sits below the fold
      const title = $("review-title");
      title.tabIndex = -1;
      title.focus({ preventScroll: true });
      dialog.scrollTop = 0;
    }
  }

  async function decide(approve) {
    const current = review;
    if (!current || current.busy || performance.now() >= current.deadline) return;
    current.busy = true;
    $("approve").disabled = true;
    $("reject").disabled = true;
    $("review-error").textContent = "";
    try {
      const reply = await request("/app/api/chat/confirm", "POST", { call_id: current.approval, approve });
      if (reply?.ok !== true || reply.approved !== approve) throw problem("unconfirmed");
      if (review !== current) return;
      current.tool.change(approve ? "approved" : "rejected");
      status(approve ? "Approval received. Waiting for the tool result…" : "Action rejected.");
    } catch (error) {
      if (review !== current) return;
      current.tool.change("unknown");
      alertUser("The decision could not be confirmed. Check Operations before retrying.", error.code);
    } finally { finishReview(current); }
  }
  $("approve").onclick = () => decide(true);
  $("reject").onclick = () => decide(false);
  $("action-review").addEventListener("cancel", (event) => {
    event.preventDefault();
    decide(false);
  });

  async function receive(response, row) {
    if (!response.body || !response.headers.get("content-type")?.startsWith("text/event-stream")) {
      throw problem("invalid_stream");
    }
    const tools = new Map();
    let body;
    let thoughts;
    let text = "";
    let complete = false;
    let failed = false;
    function finishText() {
      if (body) {
        markdown(body, body.textContent);
        body.classList.remove("unfinished");
      }
      body = null;
      thoughts = null;
    }
    try {
      for await (const { event, data } of frames(response.body)) {
        const follow = timeline.scrollHeight - timeline.scrollTop - timeline.clientHeight < 96;
        if (event === "text_delta" && typeof data.text === "string") {
          if (!body) {
            body = element("div", "prose unfinished");
            row.append(body);
          }
          body.append(data.text);
          text += data.text;
          status("Receiving reply…");
        } else if (event === "thinking_delta" && typeof data.summary === "string") {
          if (!thoughts) thoughts = summary(row, "");
          thoughts.append(data.summary);
        } else if (event === "tool_call") {
          finishText();
          tools.set(data.id, renderTool(row, data));
          status("Tool requested.");
        } else if (event === "tool_confirm_required") {
          finishText();
          if (!tools.has(data.id)) tools.set(data.id, renderTool(row, data));
          showReview(data, tools.get(data.id));
        } else if (event === "tool_result") {
          finishText();
          if (review?.id === data.id) finishReview();
          tools.get(data.id)?.finish(data);
          tools.delete(data.id);
          status(outcome(data.status) + ". Waiting for reply…");
        } else if (event === "title_updated" && active?.id === data.conversation_id) {
          active.title = data.title;
          updateTitle();
        } else if (event === "usage_update") {
          usage(data);
        } else if (event === "error" || event === "aborted" || event === "session_expired") {
          failed = true;
          finishReview();
          alertUser(data.message || (event === "session_expired" ? "Your session expired." : "Reply interrupted."), data.code || event);
        } else if (event === "done") {
          complete = true;
          finishReview();
          if (data.status !== "complete" && !failed) {
            failed = true;
            alertUser("Reply interrupted. Check Operations before trying again.");
          }
        }
        if (follow || event === "tool_confirm_required") moveToEnd();
      }
      if (!failed && !complete) throw problem("incomplete");
      if (failed) row.append(element("p", "interrupted", "Reply interrupted"));
      else $("chat-announcement").textContent = "Reply available. Review tool results in the conversation.";
    } finally {
      finishText();
      for (const tool of tools.values()) tool.change("unknown");
      copyAction(row, text);
    }
  }

  async function submit(event) {
    event.preventDefault();
    const text = input.value.trim();
    if (running || !text || text.length > 32768) return;
    const controller = new AbortController();
    running = controller;
    let started = false;
    let responseRow;
    alertUser("");
    controls();
    $("chat-announcement").textContent = "";
    status("Sending…");
    try {
      if (!active) {
        const data = await request("/app/api/conversations", "POST", { model, effort }, controller.signal);
        active = data.conversation;
        updateTitle();
      }
      if (controller.signal.aborted) return;
      const turn = {
        conversation_id: active.id, content: text, model, effort, allow_search: search,
        app_context: [...context.values()],
      };
      search = false;
      clearContext();
      started = true;
      showMessage("user").append(element("div", "prose", text));
      responseRow = showMessage("assistant", model);
      input.value = "";
      resize();
      moveToEnd();
      const response = await send("/app/api/chat/stream", "POST", turn, controller.signal);
      await receive(response, responseRow);
    } catch (error) {
      const stopped = controller.signal.aborted;
      const message = stopped ? "Reply stopped." : messages.get(error.code) || "The reply could not be confirmed.";
      if (responseRow) responseRow.append(element("p", "interrupted", message));
      alertUser(message + (started ? " Check Operations before retrying any action." : ""), error.code);
    } finally {
      finishReview();
      running = null;
      status("");
      controls();
      input.focus({ preventScroll: true });
    }
  }

  $("composer").addEventListener("submit", submit);
  input.addEventListener("input", resize);
  input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || event.shiftKey || event.isComposing || event.repeat) return;
    if (matchMedia("(pointer: coarse)").matches && !event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    $("composer").requestSubmit();
  });
  $("stop-turn").onclick = () => running?.abort();
  window.addEventListener("pagehide", () => {
    drafts.clear();
    running?.abort();
  });
  $("chat-room").hidden = false;
  resize();
  loadUsage();
})();
