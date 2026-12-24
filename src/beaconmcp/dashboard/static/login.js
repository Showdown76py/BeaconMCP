// Three-step login.
//
//   1. Client ID / Secret
//   2. TOTP code, or a passkey instead
//   3. Signed in: session lifetime, optional passkey enrolment, finish
//
// Step 3 only exists when JavaScript is on: the form still posts normally
// and gets a 303 to the landing page when it isn't, so the whole passkey
// layer is progressive enhancement over a flow that already worked.
(function() {
  "use strict";

  var form = document.getElementById("login-form");
  if (!form) return;

  var card = document.querySelector(".auth-card");
  var serverBanner = document.querySelector(".auth-card > .banner");
  var s1 = document.getElementById("step-1");
  var s2 = document.getElementById("step-2");
  var s3 = document.getElementById("step-3");
  var toggle = document.getElementById("toggle-pw");
  var pw = document.getElementById("client_secret");
  var cid = document.getElementById("client_id");
  var toStep2 = document.getElementById("to-step-2");
  var back = document.getElementById("back-to-1");
  var totpInput = document.getElementById("totp");
  var verifyBtn = document.getElementById("verify-btn");
  var progress = document.getElementById("auth-progress");
  var ssoBlock = document.getElementById("sso-block");
  var clientContext = document.getElementById("client-context");
  var verifiedLabel = document.getElementById("client-verified");
  var csrfInput = document.getElementById("csrf-token");
  var step2Error = document.getElementById("step-2-error");
  var step3Error = document.getElementById("step-3-error");
  var step3Ok = document.getElementById("step-3-ok");
  var passkeyLoginBlock = document.getElementById("passkey-login-block");
  var passkeyLoginBtn = document.getElementById("passkey-login-btn");
  var passkeyAddBlock = document.getElementById("passkey-add-block");
  var addPasskeyBtn = document.getElementById("add-passkey-btn");
  var finishBtn = document.getElementById("finish-btn");

  var passkeysEnabled = card && card.dataset.passkeysEnabled === "true";
  var secureContext = card && card.dataset.secureContext === "true";
  var passkeysUsable = passkeysEnabled && secureContext &&
    window.BeaconPasskeys && window.BeaconPasskeys.supported();

  var session = null;   // payload returned by the successful login
  var busy = false;
  var locked = card.dataset.locked === "true";

  if (passkeyLoginBlock) passkeyLoginBlock.hidden = !passkeysUsable;

  // Server offers passkeys but the browser won't expose the API (insecure
  // origin): say so, rather than silently dropping the button.
  var passkeyUnsupported = document.getElementById("passkey-unsupported");
  if (passkeyUnsupported) {
    passkeyUnsupported.hidden = passkeysUsable || !passkeysEnabled;
  }

  // --- small helpers ----------------------------------------------------

  function csrf() {
    return csrfInput ? csrfInput.value : "";
  }

  function postJson(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf(),
        "X-BeaconMCP-Mode": "json",
      },
      body: JSON.stringify(body || {}),
    }).then(function(res) {
      return res.json().catch(function() { return {}; }).then(function(data) {
        return { ok: res.ok, status: res.status, data: data };
      });
    });
  }

  function showError(el, message) {
    if (!el) return;
    el.textContent = message;
    el.hidden = !message;
  }

  function showOk(el, message) {
    if (!el) return;
    el.textContent = message;
    el.hidden = !message;
  }

  // Shimmer: the button keeps its width, gains a sweeping highlight and
  // swaps its label. Kept as a class so the CSS owns the animation.
  function setLoading(btn, loading, label) {
    if (!btn) return;
    var labelEl = btn.querySelector(".btn-label");
    if (loading) {
      if (labelEl && label) {
        if (!btn.dataset.idleLabel) btn.dataset.idleLabel = labelEl.textContent;
        labelEl.textContent = label;
      }
      btn.classList.add("is-loading");
      btn.disabled = true;
    } else {
      if (labelEl && btn.dataset.idleLabel) {
        labelEl.textContent = btn.dataset.idleLabel;
        delete btn.dataset.idleLabel;
      }
      btn.classList.remove("is-loading");
      btn.disabled = false;
    }
  }

  function formatDateTime(epochSeconds) {
    if (!epochSeconds || !isFinite(epochSeconds)) return "—";
    var d = new Date(epochSeconds * 1000);
    var today = new Date();
    var sameDay = d.toDateString() === today.toDateString();
    var time = d.toLocaleTimeString(undefined, {
      hour: "2-digit", minute: "2-digit",
    });
    if (sameDay) return "today at " + time;
    return d.toLocaleDateString(undefined, {
      day: "numeric", month: "short", year: "numeric",
    }) + " at " + time;
  }

  function formatRelative(epochSeconds) {
    if (!epochSeconds || !isFinite(epochSeconds)) return "unknown";
    var secs = epochSeconds - (Date.now() / 1000);
    if (secs <= 0) return "expired";
    var hours = secs / 3600;
    if (hours < 1) return "in " + Math.max(1, Math.round(secs / 60)) + " min";
    if (hours < 48) return "in " + Math.round(hours) + " h";
    return "in " + Math.round(hours / 24) + " days";
  }

  // --- credentials and native verification field -------------------------

  if (toggle) {
    toggle.addEventListener("click", function() {
      var visible = pw.type === "password";
      pw.type = visible ? "text" : "password";
      toggle.querySelector("span").textContent = visible ? "Hide" : "Show";
      toggle.setAttribute("aria-label", visible ? "Hide client secret" : "Show client secret");
    });
  }

  function showStep(index) {
    s1.hidden = index !== 0;
    s2.hidden = index !== 1;
    s3.hidden = index !== 2;
    if (ssoBlock) ssoBlock.hidden = index !== 0;
    Array.from(progress.children).forEach(function(step, i) {
      step.classList.toggle("complete", i < index);
      if (i === index) step.setAttribute("aria-current", "step");
      else step.removeAttribute("aria-current");
    });
  }

  function goStep2() {
    if (busy || locked) return;
    if (!cid.reportValidity() || !cid.value.trim()) {
      cid.focus();
      return;
    }
    if (!pw.reportValidity()) return;
    // This is the entered client ID, not a verification result.
    if (verifiedLabel) verifiedLabel.textContent = cid.value.trim();
    if (clientContext) clientContext.hidden = false;
    if (serverBanner) serverBanner.hidden = true;
    showError(step2Error, "");
    showStep(1);
    refresh();
    totpInput.focus();
  }
  toStep2.addEventListener("click", goStep2);

  [cid, pw].forEach(function(el) {
    el.addEventListener("keydown", function(e) {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault();
        goStep2();
      }
    });
  });
  back.addEventListener("click", function() {
    if (busy) return;
    clearTotp(false);
    showError(step2Error, "");
    showStep(0);
    cid.focus();
  });

  function collectTotp() {
    return totpInput.value.trim();
  }

  function refresh() {
    verifyBtn.disabled = busy || locked || !/^[0-9]{6}$/.test(collectTotp());
    toStep2.disabled = busy || locked;
    back.disabled = busy;
    if (passkeyLoginBtn) passkeyLoginBtn.disabled = busy || locked;
  }

  totpInput.addEventListener("input", function() {
    totpInput.removeAttribute("aria-invalid");
    showError(step2Error, "");
    refresh();
  });

  function clearTotp(focus) {
    totpInput.value = "";
    refresh();
    if (focus !== false) totpInput.focus();
  }

  function lockIfRequired(data) {
    if (data && data.locked) {
      locked = true;
      cid.disabled = true;
      pw.disabled = true;
      totpInput.disabled = true;
      showError(step2Error, ((data && data.error) || "Sign-in temporarily locked.") + " Reload this page before trying again.");
    }
    refresh();
  }

  refresh();

  // --- step 3 -----------------------------------------------------------

  function showStep3(payload) {
    session = payload;
    if (serverBanner) serverBanner.hidden = true;
    // Signing in rotates the CSRF cookie; without picking the new value up
    // every follow-up fetch (passkey enrolment) would 403.
    if (payload.csrf_token && csrfInput) csrfInput.value = payload.csrf_token;
    showStep(2);
    // Credentials and the one-time code are no longer needed in the DOM.
    pw.value = "";
    totpInput.value = "";

    var who = document.getElementById("success-client");
    if (who) who.textContent = payload.client_name || payload.client_id || "—";

    var bearerEl = document.getElementById("bearer-expiry");
    if (bearerEl) {
      bearerEl.textContent = formatDateTime(payload.bearer_expires_at) +
        " (" + formatRelative(payload.bearer_expires_at) + ")";
    }
    var sessionEl = document.getElementById("session-expiry");
    if (sessionEl) sessionEl.textContent = formatDateTime(payload.session_expires_at);

    if (passkeyAddBlock) {
      var canAdd = !!(payload.passkeys_enabled && payload.secure_context &&
        window.BeaconPasskeys && window.BeaconPasskeys.supported());
      passkeyAddBlock.hidden = !canAdd;
      var addNote = document.getElementById("passkey-add-unsupported");
      if (addNote) addNote.hidden = canAdd || !payload.passkeys_enabled;
      var hint = document.getElementById("passkey-add-hint");
      if (canAdd && hint && payload.passkey_count > 0) {
        hint.textContent = payload.passkey_count === 1
          ? "1 passkey already registered. Add another for a second device."
          : payload.passkey_count + " passkeys already registered. " +
            "Add another for a second device.";
      }
    }
    document.getElementById("ready-title").focus();
    mentionUpdate();
  }

  // The toast in base.html fetched its status before this session existed,
  // so it came back 401 and stayed empty. Now that we're signed in, ask
  // again -- a pending update is worth knowing about here, one click before
  // entering the panel. Kept to a single line: this screen already has a
  // primary action and the full card (with commands) waits on the landing
  // page.
  function mentionUpdate() {
    var note = document.getElementById("update-note");
    if (!note || !window.BeaconUpdates) return;
    window.BeaconUpdates.check().then(function(data) {
      if (!data) return;
      var behind = data.behind === 1
        ? "1 commit behind" : data.behind + " commits behind";
      note.textContent = "An update is available — " + behind +
        " " + (data.branch || "main") + ". Details after signing in.";
      note.hidden = false;
    });
  }

  function finish() {
    var next = (session && session.next) || "/app/tokens";
    setLoading(finishBtn, true, "Opening…");
    window.location.href = next;
  }

  if (finishBtn) finishBtn.addEventListener("click", finish);

  // --- TOTP submit ------------------------------------------------------

  function submitTotp() {
    if (busy || locked) return;
    var code = collectTotp();
    if (!/^[0-9]{6}$/.test(code)) return;
    busy = true;
    refresh();
    showError(step2Error, "");
    setLoading(verifyBtn, true, "Verifying…");

    var body = new URLSearchParams();
    body.set("csrf_token", csrf());
    body.set("client_id", cid.value.trim());
    body.set("client_secret", pw.value);
    body.set("totp", code);
    var nextField = form.querySelector('input[name="next"]');
    if (nextField) body.set("next", nextField.value);

    fetch("/app/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-CSRF-Token": csrf(),
        "X-BeaconMCP-Mode": "json",
      },
      body: body.toString(),
    }).then(function(res) {
      return res.json().catch(function() { return {}; }).then(function(data) {
        return { ok: res.ok, data: data };
      });
    }).then(function(res) {
      busy = false;
      setLoading(verifyBtn, false);
      if (res.ok && res.data && res.data.ok) {
        showStep3(res.data);
        return;
      }
      showError(step2Error, (res.data && res.data.error) || "Sign-in failed. Try again.");
      clearTotp(false);
      totpInput.setAttribute("aria-invalid", "true");
      lockIfRequired(res.data);
      if (!locked) totpInput.focus();
    }).catch(function() {
      busy = false;
      setLoading(verifyBtn, false);
      showError(step2Error, "Network error. Try again.");
      refresh();
    });
  }

  form.addEventListener("submit", function(e) {
    e.preventDefault();
    if (!s1.hidden) {
      goStep2();
    } else {
      submitTotp();
    }
  });

  // --- passkey sign-in (step 2) ----------------------------------------

  if (passkeyLoginBtn) {
    passkeyLoginBtn.addEventListener("click", function() {
      if (busy || locked) return;
      var clientId = cid.value.trim();
      var secret = pw.value;
      if (!clientId || !secret) {
        showError(step2Error, "Enter your client credentials first.");
        return;
      }
      busy = true;
      refresh();
      showError(step2Error, "");
      setLoading(passkeyLoginBtn, true, "Waiting for your passkey…");

      var nextField = form.querySelector('input[name="next"]');
      postJson("/app/api/passkeys/auth/options", {
        client_id: clientId,
        client_secret: secret,
      }).then(function(res) {
        if (!res.ok || !res.data.ok) {
          lockIfRequired(res.data);
          throw new Error(res.data.error || "Passkey sign-in unavailable.");
        }
        return window.BeaconPasskeys.authenticate(res.data.options)
          .then(function(assertion) {
            return postJson("/app/api/passkeys/auth/verify", {
              client_id: clientId,
              client_secret: secret,
              state: res.data.state,
              credential: assertion,
              next: nextField ? nextField.value : "",
            });
          });
      }).then(function(res) {
        busy = false;
        setLoading(passkeyLoginBtn, false);
        refresh();
        if (res.ok && res.data && res.data.ok) {
          showStep3(res.data);
          return;
        }
        showError(step2Error, (res.data && res.data.error) || "Passkey rejected.");
        lockIfRequired(res.data);
      }).catch(function(err) {
        busy = false;
        setLoading(passkeyLoginBtn, false);
        refresh();
        showError(step2Error, window.BeaconPasskeys.describeError(err));
      });
    });
  }

  // --- passkey enrolment (step 3) --------------------------------------

  if (addPasskeyBtn) {
    addPasskeyBtn.addEventListener("click", function() {
      showError(step3Error, "");
      showOk(step3Ok, "");
      setLoading(addPasskeyBtn, true, "Follow your device prompt…");

      postJson("/app/api/passkeys/register/options", {}).then(function(res) {
        if (!res.ok) throw new Error(res.data.error || "Could not start registration.");
        return window.BeaconPasskeys.register(res.data.options)
          .then(function(attestation) {
            return postJson("/app/api/passkeys/register/verify", {
              state: res.data.state,
              credential: attestation,
            });
          });
      }).then(function(res) {
        setLoading(addPasskeyBtn, false);
        if (res.ok && res.data && res.data.ok) {
          showOk(step3Ok, "Passkey “" + res.data.passkey.label +
                 "” registered. Next time you can skip the 2FA code.");
          addPasskeyBtn.disabled = true;
          var hint = document.getElementById("passkey-add-hint");
          if (hint) hint.hidden = true;
          return;
        }
        showError(step3Error, (res.data && res.data.error) || "Registration failed.");
      }).catch(function(err) {
        setLoading(addPasskeyBtn, false);
        showError(step3Error, window.BeaconPasskeys.describeError(err));
      });
    });
  }

  progress.hidden = false;
  toStep2.hidden = false;
  toggle.hidden = false;
  back.hidden = false;
  showStep(0);
  refresh();
})();
