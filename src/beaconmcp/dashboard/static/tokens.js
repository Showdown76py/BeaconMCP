(() => {
  "use strict";

  for (const button of document.querySelectorAll("[data-copy-target]")) {
    const target = document.getElementById(button.dataset.copyTarget);
    const status = document.getElementById(button.dataset.copyTarget + "-status");
    if (!target || !status) continue;
    button.hidden = false;
    let timer;
    button.addEventListener("click", async () => {
      if (button.getAttribute("aria-disabled") === "true") return;
      clearTimeout(timer);
      button.setAttribute("aria-disabled", "true");
      status.textContent = "";
      try {
        if (!target.textContent) throw new Error();
        await navigator.clipboard.writeText(target.textContent);
        status.removeAttribute("data-error");
        status.textContent = "Copied to clipboard.";
        timer = setTimeout(() => { status.textContent = ""; }, 2500);
      } catch {
        status.dataset.error = "";
        const reveal = target.closest("details")?.open === false ? "Reveal the value, then " : "";
        status.textContent = "Clipboard unavailable. " + (reveal || "Please ") + "select and copy the text manually.";
      } finally {
        button.removeAttribute("aria-disabled");
      }
    });
  }

  const create = document.getElementById("create-token");
  for (const link of document.querySelectorAll('a[href="#create-token"]')) {
    link.addEventListener("click", event => {
      if (create?.tagName !== "DETAILS" || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      create.open = true;
      const target = create.querySelector('input[name="name"]:enabled, a[href]') || create.querySelector("summary");
      target.focus();
    });
  }

  for (const details of document.querySelectorAll(".access details")) {
    details.addEventListener("keydown", event => {
      if (event.key !== "Escape" || !details.open) return;
      details.open = false;
      details.querySelector("summary").focus();
    });
    details.addEventListener("toggle", () => {
      if (details.open) return;
      const code = details.querySelector('input[name="totp"]');
      if (code) code.value = "";
    });
  }

  const secret = document.getElementById("issued-value");
  window.addEventListener("pagehide", () => {
    if (secret) secret.value = secret.textContent = "";
    for (const input of document.querySelectorAll('input[name="totp"]')) input.value = "";
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted && secret) window.location.replace(document.querySelector(".issued a").href);
  });

  for (const form of document.querySelectorAll('.access form[method="post"]:not(#passkey-form)')) {
    const button = form.querySelector('button[type="submit"]');
    if (!button) continue;
    form.addEventListener("submit", event => {
      if (button.disabled) event.preventDefault();
      else {
        button.disabled = true;
        window.addEventListener("pageshow", () => { button.disabled = false; }, { once: true });
      }
    });
  }

  const keys = window.BeaconPasskeys;
  const form = document.getElementById("passkey-form");
  if (!form || !keys?.supported()) return;
  const button = form.querySelector("button");
  const status = form.querySelector('[role="status"]');
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (button.disabled) return;
    const label = form.elements.label.value.trim();
    if (!label) {
      status.dataset.error = "";
      status.textContent = "Enter a passkey name.";
      form.elements.label.focus();
      return;
    }
    button.disabled = true;
    status.removeAttribute("data-error");
    status.textContent = "Follow the prompt on your device.";
    try {
      await keys.enroll("/app/api/passkeys/register", { label }, form.elements.csrf_token.value);
      // fragment navigation leaves the list stale and reload could repeat a post
      const refresh = document.createElement("form");
      refresh.action = "/app/tokens#passkeys";
      refresh.method = "get";
      document.body.append(refresh);
      refresh.submit();
    } catch (error) {
      status.dataset.error = "";
      status.textContent = error.message === "unauthorized" || error.message === "bearer_expired"
        ? "Session expired. Reload the page to sign in again."
        : keys.describeError(error);
      button.disabled = false;
      button.focus();
    }
  });
  document.getElementById("create-passkey").hidden = false;
  document.getElementById("passkey-help").hidden = true;
})();
