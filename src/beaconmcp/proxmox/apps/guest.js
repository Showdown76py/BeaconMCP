const GuestActions = (() => {
  "use strict";
  const { id, element, note } = Panel;
  const actions = {
    start: { label: "Start", tool: "proxmox_vm_start", effect: "Power on this guest." },
    shutdown: { label: "Shut down", tool: "proxmox_vm_stop", effect: "Request a clean shutdown. Services will go offline." },
    restart: { label: "Restart", tool: "proxmox_vm_restart", effect: "Reboot this guest. Running services will be interrupted." },
    config: { label: "Apply changes", tool: "proxmox_vm_config", effect: "Change the saved configuration. Some changes may need a restart." },
  };
  const supported = () => MCPApp.supports("serverTools");
  const refusals = {
    confirmation_required: "This action needs separate confirmation in the host.",
    role_required: "Your role does not allow this action.",
    csrf: "Reload the host to renew the request.",
    unauthorized: "Sign in again to continue.",
    bearer_expired: "Sign in again to continue.",
    invalid_request: "The host declined the request. Check the target and settings.",
  };
  const dialog = element("dialog");
  const heading = element("h2");
  const description = element("p");
  const effect = element("p");
  const cancel = element("button", "Cancel");
  const confirm = element("button");
  const check = element("button", "Check status");
  const subject = element("strong");
  const outcome = element("p");
  const reference = element("code");
  const activity = element("section", null, "activity");
  let load;
  let task;
  let busy = false;
  let stale = false;

  function lock(value) {
    busy = value;
    id("refresh").disabled = busy;
    id("controls").disabled = busy || stale || Boolean(task);
    check.disabled = busy;
    id("panel").setAttribute("aria-busy", String(busy));
  }

  function report(message, kind = "") {
    activity.hidden = false;
    activity.dataset.kind = kind;
    outcome.textContent = message;
    check.hidden = !task;
    if (task) reference.textContent = task.upid;
    reference.hidden = !reference.textContent;
  }

  function sync(target, state) {
    MCPApp.updateModelContext({ node: target.node, vmid: target.vmid, ...state }).catch(() => {
      note("The host could not update conversation context.", "warn");
    });
  }

  async function refresh() {
    if (busy) return;
    lock(true);
    note("Refreshing…");
    try {
      await load();
      stale = false;
      if (!task) activity.hidden = true;
    } catch (error) {
      stale = true;
      note("Showing the previous snapshot. " + error.message, "error");
    } finally { lock(false); }
  }

  async function track() {
    const { target, upid, action } = task;
    const label = actions[action].label;
    try {
      const row = await Panel.readTask(target.node, upid);
      if (row.id != null && String(row.id) !== String(target.vmid)) throw new Error("Task identity changed.");
      if (row.state === "running") {
        report(label + " · Task running. Check again for the outcome.");
        return;
      }
      const result = {
        succeeded: ["Task succeeded.", "success"],
        failed: ["Task failed.", "error"],
        warning: ["Task finished with warnings.", "warn"],
        cancelled: ["Task cancelled.", "warn"],
      };
      const [message, kind] = result[row.state];
      task = null;
      report(label + " · " + message + (kind === "success" ? "" : " " + row.exitstatus.slice(0, 250)), kind);
      sync(target, { action, taskState: row.state });
      try {
        await load();
        stale = false;
      } catch (error) {
        stale = true;
        note("Snapshot out of date. " + error.message, "warn");
      }
    } catch (error) {
      report("Outcome unknown. " + error.message + " Check the task before repeating this action.", "warn");
    }
  }

  function matches(actual, expected) {
    return Panel.guest(actual) && ["node", "vmid", "type", "status", "name"].every(key => actual[key] === expected[key]);
  }

  async function run(target, action, changes) {
    if (busy || stale || task || !supported()) return;
    lock(true);
    const args = { node: target.node, vmid: target.vmid };
    const plan = actions[action];
    const fields = Object.keys(changes);
    let submitted = false;
    let acknowledged = false;
    activity.hidden = true;
    subject.textContent = "Guest " + target.vmid + " on " + target.node;
    reference.textContent = "";
    note("Checking the guest before submitting…");
    try {
      const current = await MCPApp.callTool("proxmox_vm_panel", args);
      if (!matches(current, target) || fields.some(key => current[key] !== target[key]) ||
          (action === "config" && current.config_error)) {
        throw new Error("The guest or its settings changed.");
      }
      note("Waiting for the host…");
      const updates = {};
      if ("cores" in changes) updates.cores = changes.cores;
      if ("memory_mb" in changes) updates.memory = changes.memory_mb;
      submitted = true;
      const response = await MCPApp.callTool(plan.tool, action === "config" ? { ...args, updates } : args);
      acknowledged = true;
      note();
      if (![undefined, "pending", "success"].includes(response.status) || response.node !== target.node || response.vmid !== target.vmid) {
        throw new Error("The response did not identify this guest.");
      }
      if (action === "config") {
        if (response.action !== "config_update" || !MCPApp.record(response.applied) ||
            Object.keys(response.applied).length !== fields.length ||
            Object.keys(updates).some(key => response.applied[key] !== updates[key])) {
          throw new Error("The host did not confirm the requested settings.");
        }
        const fresh = await load();
        if (!matches(fresh, target) || fresh.config_error || fields.some(key => fresh[key] !== changes[key])) {
          throw new Error("Read-back did not confirm the requested settings.");
        }
        report("Saved settings verified. Running resources may change after a restart.", "success");
        sync(target, { configured: updates });
      } else {
        if (!Panel.validTask(response.upid, target.node) || response.upid.split(":")[6] !== String(target.vmid) ||
            response.action !== action || response.state !== "pending" || response.force) {
          throw new Error("No matching task receipt.");
        }
        task = { target, upid: response.upid, action };
        report(plan.label + " submitted. Checking the task…");
        await track();
      }
    } catch (error) {
      note();
      if (submitted && !acknowledged && Object.hasOwn(refusals, error.refusal)) {
        report("No change submitted. " + refusals[error.refusal], "warn");
        return;
      }
      stale = true;
      const next = action === "config" ? " Refresh and verify settings before retrying."
        : " Check task history and refresh before retrying.";
      report((submitted ? "Outcome unverified. " : "No change submitted. ") + error.message +
        (submitted ? next : " Refresh and review again."), "error");
    } finally {
      lock(false);
      activity.focus();
    }
  }

  function review(target, action, changes = {}) {
    if (busy || stale || task || dialog.open || !supported() || !Panel.guest(target)) return;
    if (action === "start" ? target.status !== "stopped" : action !== "config" && target.status !== "running") return;
    const plan = actions[action];
    heading.textContent = plan.label;
    description.textContent = [target.type === "qemu" ? "VM" : "Container", target.vmid, "on", target.node].join(" ");
    if (typeof target.name === "string" && target.name) description.append(" · ", element("bdi", target.name));
    const delta = [];
    if ("cores" in changes) delta.push("CPU cores " + target.cores + " → " + changes.cores);
    if ("memory_mb" in changes) delta.push("Memory " + target.memory_mb + " → " + changes.memory_mb + " MiB");
    effect.textContent = [plan.effect, ...delta].join("\n");
    confirm.textContent = plan.label;
    confirm.className = ["shutdown", "restart"].includes(action) ? "danger" : "primary";
    confirm.onclick = () => {
      dialog.close();
      run(target, action, changes);
    };
    dialog.showModal();
    cancel.focus();
  }

  function init(refreshSnapshot) {
    load = refreshSnapshot;
    heading.id = "review-title";
    effect.id = "effect";
    description.id = "target";
    dialog.setAttribute("aria-labelledby", heading.id);
    dialog.setAttribute("aria-describedby", "target effect");
    cancel.onclick = () => dialog.close();
    const buttons = element("div", null, "buttons");
    buttons.append(cancel, confirm);
    dialog.append(heading, description, effect, buttons);
    activity.tabIndex = -1;
    activity.hidden = true;
    outcome.setAttribute("role", "status");
    activity.append(subject, outcome, reference, check);
    id("note").after(activity);
    document.body.append(dialog);
    check.onclick = async () => {
      if (!task || busy) return;
      lock(true);
      report("Checking the task…");
      try { await track(); }
      finally { lock(false); if (check.hidden) activity.focus(); }
    };
    id("refresh").onclick = refresh;
    lock(false);
  }

  return { init, review };
})();
