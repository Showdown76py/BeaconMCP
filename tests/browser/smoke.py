"""Drive the installed HTTP stack with an isolated, synthetic lab."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import pyotp
from lab import serve
from playwright.sync_api import Page, sync_playwright

SCREENS = {
    "desktop": (1440, 940, "light"),
    "mobile": (390, 844, "dark"),
    "compact": (320, 640, "light"),
    "landscape": (720, 470, "dark"),
}
AUDIT = """async () => {
    const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
    const result = await axe.run(document, {runOnly: {type:"tag", values:tags}});
    return result.violations.map(v => ({
      rule: v.id, nodes: v.nodes.map(n => n.target)
    }));
}"""


def loopback_only(event, args):
    if event == "socket.connect" and isinstance(args[1], tuple):
        if args[1][0] not in ("127.0.0.1", "::1"):
            raise AssertionError("Only loopback connections are allowed")


class Checks:
    def __init__(self, directory: Path, mode: str, axe: str | None):
        self.directory = directory
        self.mode = mode
        self.axe = axe
        self.results = {}

    def __call__(self, page: Page, name: str):
        filename = f"{name}-{self.mode}.png"
        assert filename not in self.results
        page.screenshot(path=self.directory / filename, animations="disabled")
        size = page.evaluate("({content:document.documentElement.scrollWidth, viewport:innerWidth})")
        violations = None
        if self.axe:
            page.evaluate(self.axe)
            violations = page.evaluate(AUDIT)
        self.results[filename] = {**size, "violations": violations}
        print(filename, size, "rules", [v["rule"] for v in violations] if violations is not None else "off")
        assert size["content"] <= size["viewport"] + 1, filename

    def finish(self):
        path = self.directory / f"report-{self.mode}.json"
        path.write_text(json.dumps(self.results, indent=2), encoding="utf-8")
        failures = [name for name, result in self.results.items() if result["violations"]]
        assert not failures, failures


def sign_in(page, url, clients, capture, *, native=False, maintenance=False):
    page.goto(url + "/app/login")
    capture(page, "login")
    cid, secret, seed = clients.create("Demo operator")
    page.fill("#client_id", cid)
    page.fill("#client_secret", secret)
    if not native:
        page.locator("#to-step-2").press("Enter")
    first = time.time() - (20 if maintenance else 0)
    page.fill("#totp", pyotp.TOTP(seed).at(first))
    page.locator("#verify-btn").press("Enter")
    if not native:
        page.wait_for_selector("#finish-btn")
        capture(page, "success")
        page.locator("#finish-btn").press("Enter")
    page.wait_for_url("**/app/overview")
    return seed


def sign_out(page, url, mode):
    if mode != "desktop" and page.locator("#menu-toggle").is_visible():
        if page.locator("#menu-toggle").get_attribute("aria-expanded") != "true":
            page.click("#menu-toggle")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url("**/app/login")
    response = page.request.get(url + "/app/overview", max_redirects=0)
    assert response.status == 302 and response.headers["location"].startswith("/app/login")


def access(page, url, capture):
    page.goto(url + "/app/tokens")
    capture(page, "tokens")
    page.select_option("#guide-client", "vscode")
    page.get_by_role("button", name="Show guide").click()
    page.wait_for_url("**/app/tokens?client=vscode*")
    assert page.input_value("#guide-client") == "vscode"
    assert "BEACONMCP_TOKEN" not in page.locator(".by-client .steps").inner_text()
    page.goto(url + "/app/connectors")
    assert urlsplit(page.url).path == "/app/connectors"
    capture(page, "connectors")


def overview(page, url, shape, mode, fixtures, capture):
    if shape in ("mixed", "pve"):
        page.locator("#console-refresh:enabled").wait_for()
        print("overview:", page.locator("#console-status").inner_text()[:100])
        assert page.locator("#node-rows tr").count() == 3
        assert page.locator("#guest-rows tr").count() == 8
    capture(page, "overview")
    if shape in ("mixed", "pve"):
        page.fill("#guest-search", "media")
        assert page.locator("#guest-rows tr").count() == 1
        page.get_by_role("button", name="media-archive · 201").press("Enter")
        page.get_by_text("27 GiB", exact=True).first.wait_for()
        capture(page, "guest")
        page.keyboard.press("Escape")
        page.fill("#guest-search", "")
        fixtures.partial = True
        page.click("#console-refresh")
        page.locator("#console-refresh:enabled").wait_for()
        assert "Partial" in page.inner_text("#console-status")
        capture(page, "partial")
        fixtures.partial = False
        page.route("**/app/api/mcp/call", lambda r: r.fulfill(status=503, json={}))
        page.click("#console-refresh")
        page.locator("#console-refresh:enabled").wait_for()
        assert "previous snapshot" in page.inner_text("#console-status")
        capture(page, "error")
        page.unroute("**/app/api/mcp/call")
    if shape in ("mixed", "bmc"):
        page.locator("[data-device]").click()
        page.get_by_text("Power on", exact=False).first.wait_for()
        capture(page, "controller")
        fixtures.controller_error = True
        page.locator("[data-device]").click()
        page.locator(".device-list output").filter(has_text="trusted CA").wait_for()
        capture(page, "controller-failure")
        fixtures.controller_error = False
    page.goto(url + "/app/operations", wait_until="networkidle")
    capture(page, "operations")
    if shape in ("mixed", "pve"):
        assert page.locator("#task-rows tr").count() == 6
        page.get_by_role("button", name="Start VM").first.click()
        page.locator("#detail-values").get_by_text("succeeded", exact=True).wait_for()
        capture(page, "task")
        page.keyboard.press("Escape")
    for route in ["settings", "usage"]:
        page.goto(url + "/app/" + route, wait_until="networkidle")
        capture(page, route)
    if mode != "desktop":
        page.click("#menu-toggle")
        capture(page, "menu")
        page.keyboard.press("Escape")
        assert page.locator("#menu-toggle").get_attribute("aria-expanded") == "false"
    else:
        page.select_option("#theme-mode", "dark")
        page.goto(url + "/app/overview", wait_until="networkidle")
        assert page.locator("html").get_attribute("data-theme") == "dark"
        capture(page, "dark")


def chat(page, url, height, fixtures, capture):
    page.goto(url + "/app/chat", wait_until="networkidle")
    page.wait_for_selector("#chat-room")
    assert page.locator("#composer-send").bounding_box()["y"] < height - 38
    assert page.locator("#timeline").bounding_box()["height"] >= 108
    capture(page, "chat")
    page.click("#open-options")
    capture(page, "chat-settings")
    page.select_option("#model", "gemini-3.5-flash-lite")
    page.select_option("#effort", "medium")
    page.click("#options-form .btn-primary")
    page.click("#open-usage")
    page.get_by_text("Usage details", exact=True).wait_for()
    capture(page, "chat-usage")
    page.keyboard.press("Escape")

    def submit(text):
        page.fill("#composer-input", text)
        page.click("#composer-send")

    submit("Restart the media archive on orion.")
    page.wait_for_selector("#action-review[open]")
    assert page.evaluate("document.activeElement.id") == "reject"
    capture(page, "confirm")
    page.keyboard.press("Escape")
    page.get_by_text("Rejected", exact=True).wait_for()
    page.get_by_text("This is an isolated fixture. No action was sent.").wait_for()
    capture(page, "rejected")
    page.click("#open-history")
    page.wait_for_selector(".history-link")
    capture(page, "history")
    page.click(".history-link")
    page.get_by_text("Rejected", exact=True).wait_for()
    page.click("#new-chat")
    submit("Format")
    page.get_by_text("Café", exact=True).wait_for()
    assert page.locator("#thread script").count() == 0 and page.locator("#thread a").count() == 1
    capture(page, "format")
    page.click("#new-chat")
    submit("Interrupted")
    page.get_by_text("Reply interrupted", exact=True).wait_for()
    capture(page, "interrupted")
    page.click("#new-chat")
    submit("Wait")
    page.get_by_text("Waiting for data.").wait_for()
    page.click("#stop-turn")
    page.locator("#chat-error").get_by_text("Reply stopped.", exact=False).wait_for()
    page.click("#new-chat")
    submit("Panel")
    page.wait_for_selector(".live-panel iframe")
    page.locator(".panel-note").wait_for(state="hidden", timeout=14000)
    page.frames[1].wait_for_selector("#panel:visible")
    page.evaluate(
        "new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(r))))"
    )
    capture(page, "chat-panel")
    page.click(".live-panel header .btn")
    page.frames[1].wait_for_selector("html[data-mode=fullscreen]", state="attached")
    page.evaluate("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
    capture(page, "full-panel")
    page.keyboard.press("Escape")
    page.locator(".live-panel button", has_text="Close").click()
    assert page.locator("iframe").count() == 0
    page.click("#open-history")
    page.locator("#conv-list .btn").first.click()
    page.fill("#rename", "Test title")
    page.click("#edit-form .btn-primary")
    page.get_by_role("button", name="Edit Test title").click()
    page.click("#delete-chat")
    capture(page, "delete-chat")
    page.click("#confirm-delete")
    page.get_by_role("button", name="Edit Test title").wait_for(state="detached")
    page.keyboard.press("Escape")
    page.click("#new-chat")
    submit("Task")
    page.get_by_text("Follow this sample submission in Operations.").wait_for()
    capture(page, "pending")
    sent = []
    page.on(
        "request", lambda r: sent.append(r.post_data_json) if r.url.endswith("/app/api/mcp/call") else None
    )
    page.click(".task-link")
    page.wait_for_selector("#track-check")
    assert page.evaluate("document.activeElement.id") == "track-check"
    assert page.input_value("#track-node") == "orion"
    assert page.input_value("#track-upid") == fixtures.tasks[1]["upid"]
    assert not sent
    page.wait_for_selector("#task-rows tr")
    capture(page, "resume")
    page.keyboard.press("Enter")
    page.locator("#detail-values").get_by_text("succeeded", exact=True).wait_for()
    assert len(sent) == 1 and sent[0]["name"] == "proxmox_task_status"
    capture(page, "completed")
    page.keyboard.press("Escape")
    page.locator("#detail").wait_for(state="hidden")


def update(page, mode, fixtures, seed, capture):
    if mode == "mobile":
        page.click("#menu-toggle")
    page.locator("#update-toast").wait_for()
    capture(page, "notice")
    page.click("#update-toast a")
    page.wait_for_url("**/app/settings#updates")
    page.locator("#review-update").wait_for()
    page.locator("#updates").evaluate("el=>el.scrollIntoView()")
    capture(page, "updates")
    page.click("#review-update")
    assert page.evaluate("document.activeElement.id") == "cancel-update"
    assert page.inner_text("#approval-to") == "b" * 40
    capture(page, "approval")
    page.keyboard.press("Escape")
    assert not fixtures.applied
    fixtures.outcome = "blocked"
    page.click("#check-update")
    page.get_by_text("Inspect the signing key.").wait_for()
    assert page.locator("#review-update").is_hidden()
    page.locator("#updates").evaluate("el=>el.scrollIntoView()")
    capture(page, "blocked")
    fixtures.outcome = "ready" if mode == "desktop" else "rollback"
    page.click("#check-update")
    page.click("#review-update")
    page.fill("#approval-code", pyotp.TOTP(seed).at(time.time() + 15))
    page.get_by_role("button", name="Apply update", exact=True).click()
    page.locator("#update-state").filter(
        has_text="Restart scheduled" if mode == "desktop" else "rolled back"
    ).wait_for()
    assert fixtures.applied == ["b" * 40] and fixtures.checks.count(True) == 2
    assert page.input_value("#approval-code") == ""
    page.locator("#updates").evaluate("el=>el.scrollIntoView()")
    capture(page, "result")


def exercise(browser, options, server, mode, axe):
    url, clients, fixtures = server
    width, height, theme = SCREENS[mode]
    native = options.flow == "native"
    capture = Checks(options.output, mode, None if native else axe)
    context = browser.new_context(
        viewport={"width": width, "height": height},
        reduced_motion="reduce",
        color_scheme=theme,
        locale="en-GB",
        timezone_id="UTC",
        java_script_enabled=not native,
        service_workers="block",
    )
    errors = []

    def local(route):
        if route.request.url.startswith(url + "/"):
            route.continue_()
        else:
            errors.append("Unexpected request outside the fixture origin")
            route.abort()

    try:
        context.route("**/*", local)
        page = context.new_page()
        page.set_default_timeout(12000)
        page.on("pageerror", lambda error: errors.append(type(error).__name__))
        maintenance = options.flow == "update"
        if maintenance:
            fixtures.checks.clear()
            fixtures.applied.clear()
            fixtures.outcome = "ready"
        seed = sign_in(page, url, clients, capture, native=native, maintenance=maintenance)
        if options.flow == "overview":
            overview(page, url, options.shape, mode, fixtures, capture)
            access(page, url, capture)
        elif options.flow == "chat":
            chat(page, url, height, fixtures, capture)
        elif native:
            access(page, url, capture)
        else:
            update(page, mode, fixtures, seed, capture)
            sign_out(page, url, mode)
            fixtures.outcome = "unknown"
            seed = sign_in(page, url, clients, lambda *_: None, native=False, maintenance=True)
            page.goto(url + "/app/settings#updates")
            page.click("#review-update")
            page.fill("#approval-code", pyotp.TOTP(seed).at(time.time() + 15))
            page.get_by_role("button", name="Apply update", exact=True).click()
            page.locator("#update-state").filter(has_text="Restart unconfirmed").wait_for()
            assert fixtures.applied == ["b" * 40, "b" * 40]
            assert page.locator("#review-update").is_hidden()
            page.locator("#updates").evaluate("el=>el.scrollIntoView()")
            capture(page, "uncertain")
        sign_out(page, url, mode)
        assert not errors, errors
        capture.finish()
    finally:
        context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new local directory for artifacts")
    parser.add_argument("--flow", choices=("overview", "chat", "update", "native"), default="overview")
    parser.add_argument(
        "--browser", choices=("chrome", "chromium", "firefox", "webkit"), default="chromium"
    )
    parser.add_argument("--shape", choices=("mixed", "pve", "ssh", "bmc"), default="mixed")
    parser.add_argument("--screens", choices=SCREENS, nargs="+", default=["desktop", "mobile"])
    parser.add_argument("--axe", type=Path, help="local axe.min.js for checks on scripted pages")
    args = parser.parse_args()
    if args.flow != "overview" and args.shape != "mixed":
        parser.error("--shape is available for the overview flow")
    if args.flow == "update" and set(args.screens) - {"desktop", "mobile"}:
        parser.error("use desktop and mobile for the update scenarios")
    if not __debug__:
        parser.error("run without Python optimization so that assertions are checked")
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    axe = args.axe.read_text(encoding="utf-8") if args.axe else None
    sys.addaudithook(loopback_only)
    logging.disable(logging.INFO)
    with tempfile.TemporaryDirectory() as home:
        keep = {
            k: v
            for k, v in os.environ.items()
            if k in {"PATH", "LANG", "PLAYWRIGHT_BROWSERS_PATH", "TMPDIR", "SYSTEMROOT"}
        }
        keep.setdefault(
            "PLAYWRIGHT_BROWSERS_PATH",
            str(
                Path.home()
                / (".cache/ms-playwright" if sys.platform != "darwin" else "Library/Caches/ms-playwright")
            ),
        )
        os.environ.clear()
        os.environ.update(keep, HOME=home, PYTHON_DOTENV_DISABLED="1")
        os.chdir(home)
        with (
            serve(args.shape, args.flow == "chat", args.flow == "update") as server,
            sync_playwright() as pw,
        ):
            if args.browser == "chrome":
                browser = pw.chromium.launch(
                    channel="chrome",
                    headless=True,
                    args=["--disable-background-networking", "--disable-sync", "--no-first-run"],
                )
            else:
                browser = getattr(pw, args.browser).launch(headless=True)
            print(args.browser, browser.version, args.flow, args.shape)
            try:
                for mode in args.screens:
                    exercise(browser, args, server, mode, axe)
            finally:
                browser.close()


if __name__ == "__main__":
    main()
