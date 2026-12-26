(() => {
  "use strict";

  const byId = id => document.getElementById(id);
  const form = byId("login-form");
  if (!form) return;

  const settings = document.querySelector(".auth-card").dataset;
  const steps = [byId("step-1"), byId("step-2"), byId("step-3")];
  const progress = byId("auth-progress");
  const client = byId("client_id");
  const secret = byId("client_secret");
  const toggle = byId("toggle-pw");
  const code = byId("totp");
  const csrf = byId("csrf-token");
  const advance = byId("to-step-2");
  const edit = byId("back-to-1");
  const verify = byId("verify-btn");
  const finish = byId("finish-btn");
  const keys = window.BeaconPasskeys;
  const useKey = byId("passkey-login-btn");
  const addKey = byId("add-passkey-btn");
  const canUseKey = settings.passkeysEnabled === "true" &&
    settings.secureContext === "true" && keys?.supported();
  let destination = "/app/tokens";
  let busy = false;
  let locked = settings.locked === "true";
  let lockedClient = settings.codeLocked === "true" ? client.value.trim() : null;
  const codeLocked = () => lockedClient === client.value.trim();

  function message(id, text = "") {
    const box = byId(id);
    if (!box) return;
    box.textContent = text;
    box.hidden = !text;
  }

  function showStep(index) {
    steps.forEach((section, i) => { section.hidden = index !== i; });
    const sso = byId("sso-block");
    if (sso) sso.hidden = index !== 0;
    Array.from(progress.children).forEach((item, i) => {
      if (i === index) item.setAttribute("aria-current", "step");
      else item.removeAttribute("aria-current");
    });
  }

  function refresh() {
    client.disabled = secret.disabled = locked;
    toggle.hidden = locked;
    code.disabled = locked || codeLocked();
    code.readOnly = busy;
    advance.disabled = edit.disabled = busy || locked;
    verify.disabled = busy || code.disabled || !/^[0-9]{6}$/.test(code.value);
    if (useKey) useKey.disabled = busy || locked;
  }

  function reveal(visible) {
    secret.type = visible ? "text" : "password";
    toggle.textContent = visible ? "Hide" : "Show";
    toggle.setAttribute("aria-label", toggle.textContent + " client secret");
  }

  function enterCode() {
    if (busy || locked || !client.reportValidity() || !secret.reportValidity()) return;
    if (!client.value.trim()) {
      message("step-1-error", "Enter your client ID.");
      client.focus();
      return;
    }
    reveal(false);
    byId("client-verified").textContent = client.value.trim();
    byId("client-context").hidden = false;
    message("step-1-error");
    message("step-2-error", codeLocked() ? "Codes are locked. Reload in 5 minutes to try again." : "");
    showStep(1);
    refresh();
    if (codeLocked()) byId("verification-title").focus();
    else code.focus();
  }

  function editCredentials(error = "") {
    if (busy) return;
    code.value = "";
    code.removeAttribute("aria-invalid");
    message("step-1-error", error);
    showStep(0);
    if (error) {
      secret.value = "";
      secret.focus();
    } else client.focus();
  }

  function dateTime(seconds) {
    return new Date(seconds * 1000).toLocaleString(undefined, {
      day: "numeric", month: "short", year: "numeric",
      hour: "2-digit", minute: "2-digit", timeZoneName: "short",
    });
  }

  function signedIn(data) {
    // passkey enrollment needs the rotated csrf token
    csrf.value = data.csrf_token;
    if (typeof data.next === "string" && data.next.startsWith("/app/")) destination = data.next;
    secret.value = "";
    code.value = "";
    byId("success-client").textContent = data.client_name || data.client_id || client.value;
    byId("bearer-expiry").textContent = dateTime(data.bearer_expires_at);
    byId("session-expiry").textContent = dateTime(data.session_expires_at);
    if (data.passkeys_enabled) {
      const canAdd = data.secure_context && keys?.supported();
      byId("passkey-add-block").hidden = !canAdd;
      byId("passkey-add-unsupported").hidden = canAdd;
      if (data.passkey_count > 0) addKey.textContent = "Add another passkey";
    }
    showStep(2);
    byId("ready-title").focus();
    const update = byId("update-note");
    if (update && data.may_check_updates && window.BeaconUpdates) {
      window.BeaconUpdates.check().then(data => {
        if (data?.available && !window.BeaconUpdates.dismissed?.(data.latest_sha)) {
          message("update-note", "An update is available. Review it in Settings.");
        }
      });
    }
  }

  async function submitCode(credentials, next) {
    const body = new URLSearchParams({ ...credentials, next, csrf_token: csrf.value, totp: code.value });
    const response = await fetch("/app/login", {
      method: "POST", credentials: "same-origin", redirect: "error",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-CSRF-Token": csrf.value, "X-BeaconMCP-Mode": "json",
      },
      body: body.toString(),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok && data?.ok === true) return null;
    return data;
  }

  async function signIn(withKey) {
    const button = withKey ? useKey : verify;
    if (busy || locked || button.disabled || steps[1].hidden) return;
    const label = button.textContent;
    const credentials = { client_id: client.value.trim(), client_secret: secret.value };
    const next = form.querySelector('input[name="next"]')?.value || "";
    busy = true;
    refresh();
    message("step-2-error");
    button.textContent = withKey ? "Waiting for passkey…" : "Verifying…";
    let data;
    try {
      data = withKey
        ? await keys.signIn("/app/api/passkeys/auth", credentials, { ...credentials, next }, csrf.value)
        : await submitCode(credentials, next);
    } catch (error) {
      data = { network: true, error: withKey ? keys.describeError(error) : "Could not reach BeaconMCP. Try again." };
    } finally {
      busy = false;
      button.textContent = label;
    }

    if (data?.ok === true && !data.error && typeof data.csrf_token === "string" && data.csrf_token &&
        Number.isFinite(data.bearer_expires_at) && Number.isFinite(data.session_expires_at)) {
      signedIn(data);
      return;
    }
    if (!withKey) code.value = "";
    if (data?.code_locked === true) lockedClient = credentials.client_id;
    locked = data?.locked === true && data.code_locked !== true;
    refresh();
    if (data?.error === "Invalid credentials.") {
      editCredentials("Check your client ID and re-enter your secret.");
    } else if (locked || data?.error === "csrf") {
      editCredentials(data.error === "csrf"
        ? "This page expired. Reload to sign in again."
        : (data.error || "Too many attempts.") + " Reload before trying again.");
      byId("credentials-title").focus();
    } else if (codeLocked() && !withKey) {
      message("step-2-error", "Too many attempts. Reload in 5 minutes to use a code.");
      byId("verification-title").focus();
    } else {
      message("step-2-error", data?.error || "Could not confirm sign-in. Reload and try again.");
      if (withKey) useKey.focus();
      else {
        if (data?.error && !data.network) code.setAttribute("aria-invalid", "true");
        code.focus();
      }
    }
  }

  toggle.addEventListener("click", () => reveal(secret.type === "password"));
  advance.addEventListener("click", enterCode);
  edit.addEventListener("click", () => editCredentials());
  for (const field of [client, secret]) {
    field.addEventListener("keydown", event => {
      if (event.key === "Enter" && !event.isComposing) {
        event.preventDefault();
        enterCode();
      }
    });
  }
  client.addEventListener("input", refresh);
  code.addEventListener("input", () => {
    code.removeAttribute("aria-invalid");
    message("step-2-error");
    refresh();
  });
  form.addEventListener("submit", event => {
    event.preventDefault();
    if (!steps[0].hidden) enterCode();
    else signIn(false);
  });
  if (useKey) {
    byId("passkey-login-block").hidden = !canUseKey;
    byId("passkey-unsupported").hidden = canUseKey;
    useKey.addEventListener("click", () => signIn(true));
  }
  if (addKey) {
    addKey.addEventListener("click", async () => {
      const label = addKey.textContent;
      addKey.disabled = finish.disabled = true;
      addKey.textContent = "Follow your device prompt…";
      message("step-3-error");
      try {
        await keys.enroll("/app/api/passkeys/register", {}, csrf.value);
        byId("passkey-add-block").hidden = true;
        message("step-3-ok", "Passkey registered. You can use it in place of a code next time.");
      } catch (error) {
        message("step-3-error", keys.describeError(error));
      } finally {
        addKey.textContent = label;
        addKey.disabled = finish.disabled = false;
      }
      if (byId("passkey-add-block").hidden) finish.focus();
      else addKey.focus();
    });
  }
  finish.addEventListener("click", () => {
    finish.disabled = true;
    finish.textContent = "Opening…";
    window.location.href = destination;
  });

  progress.hidden = advance.hidden = edit.hidden = false;
  showStep(0);
  refresh();
})();
