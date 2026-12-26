(() => {
  "use strict";

  const byId = id => document.getElementById(id);
  const challenge = byId("step-verify");
  const review = byId("step-done");
  const form = byId("authorize-form");
  const code = byId("totp");
  const verify = byId("verify-btn");
  const sso = byId("oidc-btn");
  const keys = window.BeaconPasskeys;
  const useKey = byId("passkey-btn");
  const addKey = byId("add-passkey-btn");
  const allow = byId("finish-btn");
  const deny = byId("deny-btn");
  const ticket = byId("ticket");
  const canUseKey = useKey && keys?.supported();
  let busy = false;
  let locked = Boolean(code?.disabled);

  function notice(id, text = "") {
    const box = byId(id);
    box.textContent = text;
    box.hidden = !text;
  }

  function refresh() {
    if (code) {
      code.disabled = locked;
      code.readOnly = busy;
      verify.disabled = busy || locked;
    }
    if (useKey) useKey.disabled = busy;
    if (sso) sso.disabled = busy;
    if (addKey) addKey.disabled = busy;
    allow.disabled = deny.disabled = busy || !ticket.value;
  }

  function dateTime(seconds) {
    return new Date(seconds * 1000).toLocaleString(undefined, {
      day: "numeric", month: "short", year: "numeric",
      hour: "2-digit", minute: "2-digit", timeZoneName: "short",
    });
  }

  function showReview(result) {
    code.value = "";
    if (result.role && Array.isArray(result.permissions)) {
      byId("scope-title").textContent = "Requested access · " + result.role;
      byId("scope-items").replaceChildren(...result.permissions.map((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        return li;
      }));
    }
    ticket.value = byId("deny-ticket").value = result.ticket;
    byId("ticket-expiry").textContent = dateTime(result.ticket_expires_at);
    byId("access-expiry").textContent = dateTime(result.access_expires_at);
    if (addKey) byId("passkey-add-block").hidden = !canUseKey || !result.passkeys_enabled;
    challenge.hidden = true;
    review.hidden = false;
    const title = byId("review-title");
    title.hidden = false;
    title.focus();
  }

  async function submitCode(params) {
    const response = await fetch(form.action, {
      method: "POST", credentials: "same-origin", redirect: "error",
      headers: { "X-BeaconMCP-Mode": "json" },
      body: params,
    });
    const data = await response.json().catch(() => null);
    if (!response.ok && data?.ok === true) return null;
    return data;
  }

  async function signIn(withKey) {
    if (busy || challenge.hidden || (locked && !withKey)) return;
    const params = new URLSearchParams(new FormData(form));
    const button = withKey ? useKey : verify;
    const label = button.textContent;
    notice("auth-error");
    button.textContent = withKey ? "Waiting for passkey…" : "Verifying…";
    busy = true;
    refresh();
    let result;
    try {
      if (withKey) {
        params.delete("totp");
        result = await keys.signIn("/oauth/passkey",
          { client_id: params.get("client_id") }, { params: Object.fromEntries(params) });
      } else {
        result = await submitCode(params);
      }
    } catch (error) {
      result = { network: true, error: withKey ? keys.describeError(error) : "Could not reach BeaconMCP. Try again." };
    } finally {
      busy = false;
      button.textContent = label;
    }

    if (result?.ok === true && !result.error && typeof result.ticket === "string" &&
        result.ticket.trim() && Number.isFinite(result.ticket_expires_at) &&
        Number.isFinite(result.access_expires_at)) {
      showReview(result);
      refresh();
      return;
    }
    locked = locked || result?.locked === true;
    refresh();
    if (!withKey) code.value = "";
    const message = result?.error_description || result?.error || "Could not confirm sign-in. Start again from your client.";
    notice("auth-error", locked && !withKey
      ? "Too many attempts. Reload in 5 minutes to use a code." : message);
    if (withKey) useKey.focus();
    else if (locked) byId("auth-error").focus();
    else {
      if (result?.error && !result.network) code.setAttribute("aria-invalid", "true");
      code.focus();
    }
  }

  if (code) {
    form.addEventListener("submit", event => {
      event.preventDefault();
      signIn(false);
    });
    code.addEventListener("input", () => {
      code.removeAttribute("aria-invalid");
      notice("auth-error");
    });
  }

  if (useKey && !canUseKey) byId("passkey-unsupported").hidden = false;
  if (canUseKey) {
    byId("passkey-block").hidden = false;
    useKey.addEventListener("click", () => signIn(true));
    if (ticket.value) byId("passkey-add-block").hidden = false;
    addKey.addEventListener("click", async () => {
      if (busy || !ticket.value) return;
      const label = addKey.textContent;
      busy = true;
      refresh();
      notice("passkey-error");
      addKey.textContent = "Follow your device prompt…";
      try {
        await keys.enroll("/oauth/passkey/register", { ticket: ticket.value });
        byId("passkey-add-block").hidden = true;
        notice("passkey-ok", "Passkey registered. Choose whether to allow this client.");
      } catch (error) {
        notice("passkey-error", keys.describeError(error));
      } finally {
        busy = false;
        addKey.textContent = label;
        refresh();
      }
      if (byId("passkey-add-block").hidden) byId("review-title").focus();
      else addKey.focus();
    });
  }

  for (const id of ["finish-form", "deny-form", "oidc-form"]) {
    byId(id)?.addEventListener("submit", event => {
      if (busy) {
        event.preventDefault();
        return;
      }
      busy = true;
      refresh();
      event.currentTarget.querySelector("button").textContent = id === "oidc-form" ? "Signing in…" : "Returning…";
    });
  }
  refresh();
})();
