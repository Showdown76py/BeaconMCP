# BeaconMCP interface design

A guest can be running while a restart task is still pending. Show the guest state, the task outcome and
the time of each observation separately. This distinction guides the layout, labels and use of color
throughout BeaconMCP.

Use the [dashboard guide](dashboard.md) for workflows, the [screen gallery](dashboard-demo/README.md) to
compare layouts and the [brand guide](brand.md) for artwork and clear space.

## Where to make a change

| Surface | Source | Contract |
|---|---|---|
| Shared console | [app.css](../src/beaconmcp/dashboard/static/app.css), [console.html](../src/beaconmcp/dashboard/templates/console.html), [navigation](../src/beaconmcp/dashboard/templates/console_nav.html) | Page landmarks, typography, tokens, responsive navigation and controls |
| Authentication | [auth.css](../src/beaconmcp/dashboard/static/auth.css), [OAuth page](../src/beaconmcp/dashboard/templates/authorize.html) | One focused task at a time. OAuth must work with dashboard routes disabled |
| Credentials | [access.css](../src/beaconmcp/dashboard/static/access.css), [forms](../src/beaconmcp/dashboard/templates/access_forms.html) | Native forms, deliberate disclosure of secrets and explicit revocation |
| Assistant | [chat.css](../src/beaconmcp/dashboard/static/chat.css), [chat.js](../src/beaconmcp/dashboard/static/chat.js) | Readable conversation, reachable composer and a separate action review |
| Embedded Apps | [panel.css](../src/beaconmcp/proxmox/apps/panel.css), [bridge](../src/beaconmcp/proxmox/apps/bridge.js), [dashboard host](../src/beaconmcp/dashboard/static/panel_host.js) | Isolated documents, host theme and dimensions, explicit unavailable state |

## Color and contrast

Use a white or dark canvas with ink text. Reserve cobalt for the current destination, links, focus and
primary actions. A colored dot reinforces a written state. The signal in the logo stays static in every
state.

The shared tokens below come from `app.css`. Ratios compare each token to `--bg`. The paired columns
show light and dark values, rounded for display.

| Token | Light | Dark | Light / dark contrast | Use |
|---|---|---|---|---|
| `--bg` | `#FFFFFF` | `#101520` | | Page |
| `--bg-soft` | `#F5F7FB` | `#161D2A` | | Navigation and table headings |
| `--bg-softer` | `#EDF0F6` | `#222C3C` | | Recessed areas |
| `--bg-elev` | `#FFFFFF` | `#1B2433` | | Dialogs and elevated controls |
| `--fg` | `#101726` | `#F3F6FE` | 17.91 / 16.89 | Main values and headings |
| `--fg-mid` | `#354156` | `#D6DEED` | 10.28 / 13.50 | Body copy |
| `--fg-muted` | `#566377` | `#A7B3C9` | 6.09 / 8.64 | Units, dates and secondary text |
| `--accent` | `#304FE4` | `#91A8FF` | 6.24 / 8.04 | Focus, links and selection |
| `--success` | `#096644` | `#77DCAF` | 7.01 / 10.99 | Confirmed success |
| `--warn` | `#824300` | `#FFC97E` | 7.63 / 12.09 | Partial, unknown or warning |
| `--danger` | `#AC2537` | `#FF9A9D` | 6.83 / 9.01 | Failure and destructive action |
| `--border-strong` | `#7D889F` | `#71819E` | 3.56 / 4.64 | Input and neutral button outlines |
| `--border` | `#DFE4ED` | `#303B50` | | Decorative separators only |

Pair `--accent` and `--accent-hover` with `--accent-fg`. Match each state color with its own `-soft`
background for notices. When adding a surface, calculate contrast on that surface and on each adjacent
fill. The checks use
[4.5:1 for normal text](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) and
[3:1 for boundaries needed to identify controls and states](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html),
before rounding. Across the four console surfaces the lowest `--border-strong` ratios are 3.12:1 in
light mode and 3.57:1 in dark mode.

### Theme behavior

[theme.js](../src/beaconmcp/dashboard/static/theme.js) resolves System, Light or Dark to `data-theme` on
the root element. System follows `prefers-color-scheme`. The selection uses the `theme` field in
`beaconmcp-ui-state` in local storage and follows changes from another tab. The page remains usable if
storage is blocked. With scripts off the console uses its light defaults and exposes all navigation
links. Authentication has a CSS dark fallback.

Standalone OAuth carries its own scoped `.auth-journey` rules. Keep `--auth-input` and the script-free
fallback in sync with console outlines. The panel host passes theme variables during initialization and
on host context changes. Apps use `--color-background-primary`, `--color-text-primary`,
`--color-border-secondary` and `--color-ring-primary` where provided. Their `--control` outline has its
own dark and light defaults. Test each host palette independently.

## Type and layout

- Prefer locally installed Rund. The stack falls back to system UI, the Apple system face, Segoe UI and
  sans-serif. Standalone OAuth uses the system stack. BeaconMCP distributes no Rund files and makes no
  web font request. The wordmark consists of vector outlines.
- Use `--sans` for prose and `--mono` for UPIDs, commands and literal values. The console body uses
  `.9375rem` at 1.5 line height. Page, section and subsection headings use `1.875rem`, `1.1875rem` and
  `1rem` with weight 650. Tables use `.875rem` and tabular digits.
- Separate sections with vertical space. Use `.console-header` for the page title and a page-level
  action such as Refresh. Put filters beside their results and supporting instructions in `details`. A
  shared control uses `--radius` of `.5rem`.
- At wide sizes the navigation rail is `14.5rem`. It shrinks to `12.75rem` at `68rem` and becomes a
  menu at `52rem`. The menu closes on Escape or when Tab moves outside it. Preserve focus when resizing
  across the breakpoint.
- Cap the main workspace at `86rem`, settings and usage at `68rem`, access at `70rem` and conversation
  text at `48rem`. The sign-in form fits within 444 px and the consent review within 536 px. Keep
  callback URLs and identifiers readable at narrow widths.
- At `39rem` and below, console tables show labels with each row. Provide each field's short label and
  keep column headers in the document. For a table that needs two-dimensional comparison, such as an
  assistant answer, keep the table intact inside a labeled, keyboard-scrollable region. Prevent the full
  page from scrolling sideways.

## Controls and feedback

Use a link for navigation and a button for an action. `.btn` is neutral, `.btn-primary` advances the
current task and `.btn-danger` identifies an action with consequences. Shared buttons and form controls
have a minimum height of `2.5rem` on desktop and `2.75rem` on narrow displays. Give icon-only buttons an
accessible name. Mark decorative icons as hidden from assistive technology.

Use a visible label for each field or a specific accessible name when space is constrained. Place errors
beside the field and associate hints with `aria-describedby`. Prefer one native field with
`autocomplete="one-time-code"` for verification codes so paste and autofill can supply the whole value.
Keep the token itself out of lists, copy confirmations and live announcements.

| Situation | What to show | What the next action does |
|---|---|---|
| Loading or refreshing | A concise status and any prior observation time | Wait for the current read |
| Empty result | Distinguish no configured equipment from no matching results | Check settings or clear the filter |
| Partial snapshot | Name the missing source, label unknown values, count only reported guests | Refresh the snapshot |
| Request refused | Explain what prevented dispatch | Check access, authentication or policy |
| Task accepted | Show the task ID and pending state | Inspect that exact task |
| Transport interrupted | State that the outcome is uncertain | Check status before considering a retry |
| Completed | Show the terminal result and target | Verify current state or saved configuration |

Use `role="status"` for progress, copy feedback and completed reads. Use `role="alert"` for errors
requiring attention. Announce completion once and keep streamed fragments out of live regions. Render
untrusted output as text or through the restricted
[chat renderer](../src/beaconmcp/dashboard/static/chat_render.js). Keep control characters visible in
action arguments.

## Focus and decisions

- Provide **Skip to content**, a named navigation landmark with `aria-current="page"` and a single main
  heading. The skip target is `#console-view` with `tabindex="-1"`.
- The console focus indicator is a 3 px accent outline with 3 px offset. Authentication uses a 2 px
  outline. Ensure clipped containers keep focus visible. The composer outlines its enclosing control
  when the text field receives keyboard focus.
- Use a labeled native dialog for a blocking decision. Initial focus should be on a safe action or, if
  the content overflows, the heading. Let the user reach the complete arguments before the final choice.
  Escape rejects an assistant action and cancels an unsubmitted review. Restore focus to a useful
  control after closing.
- Keep a panel's expansion and close controls reachable at narrow sizes. A request to message the
  assistant moves to an editable draft. Before sending, the user can inspect or remove pending panel
  context.
- Standard hover transitions use `--ease` over 160 ms. Respect reduced motion. In forced colors
  preserve outlines for the current destination and progress indicators. Test meaning without hue or
  animation.

## Verification

Run `node --test tests/frontend/*.test.cjs` at the repository root. The
[contrast checks](../tests/frontend/contrast.test.cjs) calculate luminance for token combinations in
both themes, including standalone OAuth and the Apps. Follow [the test guide](tests.md) for Python
dependencies and route tests.

For changes to these surfaces, repeat the relevant journeys with synthetic accounts and targets.

1. At desktop width and 320–390 px, test keyboard-only sign-in, opening and leaving the menu, finding a
   guest and checking a task. Repeat with long identifiers, enlarged text, dark mode and reduced motion.
2. Disable JavaScript and verify sign-in, consent, renewal and credential forms. Check that the
   dashboard-disabled deployment still serves OAuth.
3. Exercise an empty list, a partial read, an expired approval, a refused operation and a lost
   connection after dispatch. Confirm that no automatic retry issues a second command.
4. Test Apps both inline and expanded, including a narrow 260 px frame, a host theme change and a
   missing host. Verify keyboard cancellation and focus on return to the composer.

The redesign was checked in isolated Chrome sessions with synthetic data, selected axe-core WCAG A and
AA rules, computed contrast checks, keyboard journeys and a virtual authenticator. The Apps also ran
against a separate SDK test host. These checks cover selected states. They do not establish full
accessibility conformance, physical device or screen reader compatibility, every host theme, live
provider behavior or behavior on real infrastructure.
