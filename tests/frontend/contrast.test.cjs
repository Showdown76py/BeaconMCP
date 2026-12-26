const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

function colors(file, selector) {
  const css = readFileSync(join(__dirname, "../../src/beaconmcp", file), "utf8");
  const rule = css.split(selector + " {")[1]?.split("}")[0];
  assert.ok(rule, selector);
  return Object.fromEntries([...rule.matchAll(/--([\w-]+):\s*(#[\da-f]+);/gi)].map(([, key, value]) => [key, value]));
}

function luminance(hex) {
  const rgb = hex.slice(1);
  const expanded = rgb.length === 3 ? rgb.replace(/./g, "$&$&") : rgb;
  const [r, g, b] = expanded.match(/../g).map(pair => {
    const v = parseInt(pair, 16) / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function check(palette, foregrounds, backgrounds, minimum = 4.5) {
  for (const fg of foregrounds) {
    for (const bg of backgrounds) {
      const a = luminance(palette[fg]);
      const b = luminance(palette[bg]);
      const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      assert.ok(ratio >= minimum, fg + " on " + bg + " gives " + ratio + " (minimum " + minimum + ")");
    }
  }
}

for (const mode of ["light", "dark"]) {
  const dark = mode === "dark";
  const root = dark ? ':root[data-theme="dark"]' : ":root";
  const consoleColors = colors(dark ? "dashboard/static/app-dark.css" : "dashboard/static/app.css", ":root");
  const surfaces = ["bg", "bg-soft", "bg-softer", "bg-elev"];
  test(mode + " console text, notices, actions and focus", () => {
    check(consoleColors, ["fg", "fg-mid", "fg-muted", "accent", "accent-hover", "danger", "success", "warn"], surfaces);
    check(consoleColors, ["accent-fg"], ["accent", "accent-hover"]);
    for (const tone of ["accent", "danger", "success", "warn"]) {
      check(consoleColors, [tone], [tone + "-soft"]);
    }
  });

  test(mode + " console control boundaries", () => {
    check(consoleColors, ["border-strong"], surfaces, 3);
  });

  test(mode + " sign-in and standalone OAuth controls", () => {
    const prefix = dark ? '[data-theme="dark"] ' : "";
    const auth = {
      ...colors("dashboard/static/auth.css", prefix + ".auth-journey:not(.auth-page)"),
      ...colors("dashboard/static/auth.css", (dark ? prefix : "body") + ".auth-journey"),
    };
    const variants = [auth];
    if (dark) variants.push(colors("dashboard/static/auth.css", ":root:not([data-theme]) .auth-journey"));
    for (const palette of variants) {
      check(palette, ["fg", "fg-mid", "fg-muted", "accent", "danger", "success"], surfaces);
      check(palette, ["accent-fg"], ["accent", "accent-hover"]);
      check(palette, ["auth-input"], surfaces, 3);
    }
  });

  test(mode + " standalone and dashboard-hosted app controls", () => {
    const app = colors("proxmox/apps/panel.css", root);
    check(app, ["ink", "secondary", "blue", "warning", "negative", "positive"], ["canvas", "quiet"]);
    check(app, ["on-blue"], ["blue"]);
    check(app, ["control"], ["canvas", "quiet"], 3);
    check(app, ["blue"], ["rule"], 3);
    check({ ...consoleColors, control: app.control }, ["control"], surfaces, 3);
  });
}
