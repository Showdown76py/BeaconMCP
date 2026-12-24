// Copy feedback must reflect clipboard success, not simply the click.
(function () {
  for (const button of document.querySelectorAll("[data-copy]")) {
    const label = button.querySelector("span");
    const original = label?.textContent;
    const row = button.closest(".endpoint-row, .token-value-wrap");
    const message = document.createElement("p");
    message.className = "copy-feedback";
    message.setAttribute("role", "status");
    message.hidden = true;
    row?.after(message);
    let timer;

    button.addEventListener("click", async () => {
      if (timer) clearTimeout(timer);
      button.classList.remove("ok");
      button.disabled = true;
      try {
        if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable.");
        await navigator.clipboard.writeText(button.getAttribute("data-copy") || "");
        button.classList.add("ok");
        if (label) label.textContent = "Copied";
        message.textContent = "Copied to the clipboard.";
        message.hidden = false;
        timer = setTimeout(() => {
          button.classList.remove("ok");
          if (label) label.textContent = original;
          message.hidden = true;
        }, 1600);
      } catch (_) {
        if (label) label.textContent = original;
        message.textContent = "Clipboard unavailable. Select the text and copy it manually.";
        message.hidden = false;
      } finally {
        button.disabled = false;
      }
    });
  }
})();
