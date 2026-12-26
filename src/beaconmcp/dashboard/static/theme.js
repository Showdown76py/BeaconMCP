(function () {
  "use strict";
  const key = "beaconmcp-ui-state";
  const system = "(prefers-color-scheme: dark)";
  const dark = window.matchMedia(system);
  const palette = document.getElementById("theme-dark");
  const narrow = window.matchMedia("(max-width: 52rem)");
  const root = document.documentElement;
  let mode = "auto";

  function preferences() {
    try {
      const saved = JSON.parse(localStorage.getItem(key));
      return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {};
    } catch { return {}; }
  }

  function apply(value) {
    mode = ["light", "dark"].includes(value) ? value : "auto";
    root.dataset.theme = mode === "auto" ? (dark.matches ? "dark" : "light") : mode;
    if (palette) palette.media = mode === "auto" ? system : mode === "dark" ? "all" : "not all";
    const select = document.getElementById("theme-mode");
    if (select) select.value = mode;
  }

  apply(preferences().theme);
  dark.addEventListener("change", () => apply(mode));
  window.addEventListener("storage", (event) => {
    if (event.key === key || event.key === null) apply(preferences().theme);
  });
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("theme-mode");
    if (select) {
      document.getElementById("theme-control").hidden = false;
      select.value = mode;
      select.addEventListener("change", () => {
        apply(select.value);
        try { localStorage.setItem(key, JSON.stringify({ ...preferences(), theme: mode })); } catch {}
      });
    }
    const menu = document.getElementById("navigation");
    const toggle = document.getElementById("menu-toggle");
    if (!menu || !toggle) return;

    function display(open) {
      toggle.hidden = !narrow.matches;
      toggle.setAttribute("aria-expanded", String(open));
      menu.hidden = narrow.matches && !open;
    }

    display(false);
    narrow.addEventListener("change", () => {
      const wasInside = menu.contains(document.activeElement);
      display(false);
      if (narrow.matches && wasInside) toggle.focus();
    });
    toggle.addEventListener("click", () => display(menu.hidden));
    document.addEventListener("keyup", (event) => {
      if (event.key === "Tab" && narrow.matches && !menu.hidden &&
          event.target !== toggle && !menu.contains(event.target)) display(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && narrow.matches && !menu.hidden) {
        display(false);
        toggle.focus();
      }
    });
    document.querySelector(".skip").addEventListener("click", () => display(false));
  });
})();
