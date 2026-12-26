(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const toast = $("update-toast");
  const checkButton = $("check-update");
  const review = $("update-review");
  const dialog = $("update-confirm");
  const applyButton = $("review-update");
  const code = $("approval-code");
  const state = $("update-state");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content;
  const key = "beaconmcp-update-dismissed";
  const { canApply, status, previous, result } = BeaconUpdateStatus;
  let active = null;
  let reviewing = null;
  let busy = false;

  function dismissed(sha) {
    try { return Boolean(sha) && localStorage.getItem(key) === sha; }
    catch { return false; }
  }

  async function check(force = false) {
    try {
      const options = {credentials: "same-origin", cache: "no-store"};
      if (force) options.headers = {"X-CSRF-Token": csrf()};
      const response = await fetch("/app/api/update" + (force ? "?force=1" : ""), options);
      if (response.status === 401) return {error: "Sign in again to check for updates."};
      if (response.status === 403) return {error: "Update access denied. Reload the page to check your access."};
      if (!response.ok) return null;
      return await response.json();
    } catch { return null; }
  }

  window.BeaconUpdates = {check, dismissed};
  if (toast?.dataset.notify !== "yes") return;

  if (!checkButton) {
    check().then((data) => {
      if (!data?.available || !data.latest_sha || data.error || dismissed(data.latest_sha)) return;
      const foot = document.querySelector(".nav-foot");
      if (!foot) return;
      foot.prepend(toast);
      toast.hidden = false;
      toast.querySelector("button").addEventListener("click", () => {
        toast.hidden = true;
        try { localStorage.setItem(key, data.latest_sha); } catch {}
        $("theme-mode")?.focus();
      });
    });
    return;
  }

  function el(tag, value) {
    const node = document.createElement(tag);
    if (value) node.textContent = String(value).replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "");
    return node;
  }

  function message(detail) {
    state.textContent = detail.text;
    state.dataset.tone = detail.tone;
  }

  function group(label, lines, expanded = false) {
    if (!Array.isArray(lines) || !lines.length) return;
    const block = el("details");
    block.open = expanded;
    const list = el("ul");
    for (const line of lines) list.append(el("li", line));
    block.append(el("summary", label), list);
    review.append(block);
  }

  function instructions(lines) {
    if (!Array.isArray(lines) || !lines.length) return;
    const block = el("details");
    const content = el("pre", lines.join("\n"));
    content.tabIndex = 0;
    const copy = el("button", "Copy commands");
    copy.type = "button";
    copy.className = "btn";
    const note = el("span");
    note.setAttribute("role", "status");
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(content.textContent);
        note.textContent = "Copied.";
      } catch {
        note.textContent = "Select the commands and copy them manually.";
        content.focus();
      }
    });
    block.append(el("summary", "Manual installation"), el("p", "Review each command and your backups before running it."), content, copy, note);
    review.append(block);
  }

  function trust(data) {
    if (data.signature_ok === true) return "Verified with a trusted key";
    return data.require_signed || data.signature_ok === false ? "Verification failed" : "Not required by server policy";
  }

  function render(data) {
    review.replaceChildren();
    message(status(data));
    if (!data || !data.enabled) return;
    const facts = el("dl");
    facts.className = "facts";
    const fact = (name, value) => facts.append(el("dt", name), el("dd", value || "Unknown"));
    const checked = new Date(data.checked_at * 1000);
    if (data.checked_at && Number.isFinite(checked.valueOf())) fact("Checked", checked.toLocaleString());
    fact("Installation", data.install_kind);
    if (data.install_kind === "git") {
      fact("Source at startup", data.startup_sha || "Unavailable");
      fact("Checkout now", data.checkout_sha);
      fact("Update channel", data.release_tag || data.branch || data.channel);
      if (data.latest_sha) {
        fact("Target", data.latest_sha);
        fact("Signature", trust(data));
      }
    }
    if (facts.children.length) review.append(facts);
    if (data.last_update) {
      const last = previous(data.last_update);
      const note = el("p", "Previous restart. " + last.text);
      note.className = "console-status";
      note.dataset.tone = last.tone;
      review.append(note);
    }
    group("What needs attention", data.blockers, true);
    group("New environment variables", data.config?.new_env_vars, true);
    group("New configuration keys", data.config?.new_config_keys, true);
    if (Array.isArray(data.commits) && data.commits.length) {
      group("Incoming changes (" + data.commits.length + " shown)", data.commits.map(c => c.sha + " · " + c.subject));
    }
    if (typeof data.compare_url === "string" &&
        /^https:\/\/github\.com\/Showdown76py\/BeaconMCP\/compare\/[0-9a-f]{7,64}\.\.\.[0-9a-f]{7,64}$/.test(data.compare_url)) {
      const link = el("a", "Compare revisions on GitHub");
      link.href = data.compare_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      review.append(link);
    }
    instructions(data.instructions);
    if (applyButton && canApply(data)) {
      active = data;
      applyButton.hidden = false;
    }
  }

  async function refresh(force) {
    if (busy || dialog?.open) return;
    busy = true;
    active = null;
    checkButton.disabled = true;
    if (applyButton) applyButton.hidden = true;
    review.replaceChildren();
    message({text: "Checking for updates…", tone: ""});
    try { render(await check(force)); }
    catch { message({text: "Check unavailable. Verify the service and try again.", tone: "error"}); }
    finally {
      busy = false;
      checkButton.disabled = false;
    }
  }

  checkButton.addEventListener("click", () => refresh(true));
  applyButton?.addEventListener("click", () => {
    if (busy || dialog.open || !canApply(active)) return;
    reviewing = active;
    $("approval-from").textContent = reviewing.checkout_sha;
    $("approval-to").textContent = reviewing.latest_sha;
    $("approval-trust").textContent = trust(reviewing);
    const sso = reviewing.sso_user === true;
    code.value = "";
    code.hidden = code.disabled = $("approval-label").hidden = sso;
    $("approval-sso").hidden = !sso;
    dialog.showModal();
  });
  $("cancel-update")?.addEventListener("click", () => dialog.close());
  dialog?.addEventListener("close", () => {
    code.value = "";
    reviewing = null;
  });
  $("apply-update")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || !dialog.open || reviewing !== active || !canApply(reviewing)) return;
    const target = reviewing.latest_sha;
    const body = {expected_sha: target, totp: code.disabled ? "" : code.value};
    if (!code.disabled && !/^[0-9]{6}$/.test(body.totp)) return;
    busy = true;
    active = null;
    code.value = "";
    dialog.close();
    applyButton.hidden = true;
    checkButton.disabled = true;
    message({text: "Applying the reviewed revision. Keep this page open.", tone: ""});
    state.focus();
    review.replaceChildren();
    try {
      const response = await fetch("/app/api/update/apply", {
        method: "POST", credentials: "same-origin", body: JSON.stringify(body),
        headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf()},
      });
      const data = await response.json();
      message(result(response.ok, data, target));
      if (Array.isArray(data?.steps)) {
        group("Update log", data.steps.map(s => (s.ok === true ? "Passed" : "Failed") + " · " + s.step + (s.detail ? " · " + s.detail : "")), true);
      }
    } catch {
      message(result(false, null, target));
    } finally {
      busy = false;
      checkButton.disabled = false;
    }
  });
  refresh(false);
})();
