# Belay v0.3.1

Lets the desktop app set up the Belay Router, so a new install no longer
needs a terminal command before Claude Code is routed, and fixes a slow
first load of the dashboard. The code is that of
[v0.3.1-rc.1](RELEASE_NOTES_v0.3.1-rc.1.md) plus that fix. Everything in
[v0.3.0](RELEASE_NOTES_v0.3.0.md) still applies.

## New

- **"Route Claude Code through Belay" switch** in the desktop app's
  Overview, below Start on boot. Before, a fresh install did not set up the
  router: the user had to run `belay router install --agent claude-code` in
  a terminal once.
  - On runs that command as the signed-in user (never elevated, since it
    edits the user's `~/.claude/settings.json` and logon entry): it points
    Claude Code at the router, turns autostart on and starts the router if
    it is not already running. The router loads the bundled belay-1 by
    itself. The switch moves only once Belay has made the change, and shows
    Belay's error if it refuses.
  - Off removes the routing from Claude Code's settings and turns autostart
    off unless Codex still uses the router. A running router keeps running
    until sign-out.
  - When Claude Code's API address was set by something other than Belay
    (another gateway), the switch is greyed out and names that address;
    Belay never replaces it from the app. When routing is on but the router
    is not running, the switch warns that Claude Code cannot reach its model
    API.
  - The switch is hidden where it cannot work: a `belay` built without the
    router, the web build, and macOS and Linux, where nothing would keep the
    router running.
- **`belay router status [--json]`**: whether Claude Code and Codex are
  routed (and the address when Claude Code points elsewhere), whether
  autostart is on, and whether the router listens, on the port Claude Code
  is routed to. Read-only; the switch reads it.

## Changes

- The desktop app runs `belay router install`, `uninstall`, `autostart
  disable` and the launch-time `autostart resume` without output pipes
  (stdout discarded, errors through a temporary file). These can start the
  router as a long-running background process, which on Windows inherits
  `belay`'s handles and could hold an output pipe open, leaving the app
  waiting until the router exits. This is a precaution; the hang was never
  reproduced.

## Fixes

- **The dashboard no longer stays empty for many seconds after the app
  starts.** At start-up the app replays the last 500 audit rows into the
  activity feed, and the sidebar, Overview and Findings reloaded once per
  row. Each reload reads the whole audit log (about 270 ms for a 56 MB,
  37,000-row log), so a fresh start queued up to 1,000 full reads, and the
  counters stayed empty for over 15 seconds on the test machine. A burst of
  audit events now costs each view at most two reloads: the one running and
  one that picks up the rest. Reopening the window from the tray was never
  affected, since the replay runs once per app start.

## Known limitations

- belay-1 is private. An installer built with it contains the model weights
  and is for this machine only; it must not be published.
- Claude Code sessions inside the Claude desktop app are not routed, with or
  without the switch: the app sets its own API address for them. The switch
  routes Claude Code started from a terminal.
- Turning the switch off does not stop a router that is already running; it
  stops at sign-out and does not come back.
- Each dashboard reload still reads the whole audit log, which only grows:
  about 270 ms at 56 MB. The fix above bounds how many reads a start-up
  costs, not how long each one takes.
- The other limitations listed for v0.3.0 are unchanged.

## Verification

On Windows 11, 2026-11-29:

- `cargo test --workspace --features router-model --no-fail-fast -j 6`:
  1741 passed, 0 failed, 4 ignored (87 test binaries).
- `belay --version` prints `belay 0.3.1`.
- rc.1, installed over v0.3.0-rc.5, came up with nothing to fix: the
  service restarted with event tracing armed and no canary alert, the router
  came back with the desktop app and listened on 8788 with the bundled
  belay-1 on DirectML, and `belay router status` reported Claude Code
  routed, Codex not, autostart on and the router running.
- The switch, tried in that installed app: it showed on, matching the
  machine's setup. Off removed `ANTHROPIC_BASE_URL` from Claude Code's
  settings and the router's logon entry, left the user's other logon entries
  alone, and left the running router up. On put both back and reused the
  running router instead of starting a second one. Both returned promptly.
- Web (`vitest`): 398 passed in 55 files, including 6 for the start-up fix
  (a burst of 500 events during a load reloads the Overview and the sidebar
  twice, where it reloaded them 501 times before the fix). `tsc -b` clean;
  `oxlint` reports no errors.
- The installer built from the fix, installed over rc.1 with the
  application data deleted (so the app also started without its window
  data): the Overview filled in about a second after the app opened, where
  it had taken over 15 seconds. The service restarted with event tracing
  armed and no canary alert, the router came back with the desktop app and
  listened on 8788 with the bundled belay-1 on DirectML, and the routing
  was unchanged.
- The desktop app's Rust tests, clippy and the gate are as recorded for
  rc.1; no Rust code changed since.
