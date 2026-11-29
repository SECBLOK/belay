# Belay v0.3.1-rc.1

Release candidate. Lets the desktop app set up the Belay Router, so a new
install no longer needs a terminal command before Claude Code is routed.
Everything in [v0.3.0](RELEASE_NOTES_v0.3.0.md) still applies.

## New

- **"Route Claude Code through Belay" switch** in the desktop app's
  Overview, next to Start on boot. Before, a fresh install did not set up
  the router: the user had to run `belay router install --agent
  claude-code` in a terminal once.
  - On runs that command as the signed-in user (never elevated, since it
    edits the user's `~/.claude/settings.json` and logon entry): it points
    Claude Code at the router, turns autostart on and starts the router,
    which loads the bundled belay-1 by itself. The switch moves only once
    Belay has made the change, and shows Belay's error if it refuses.
  - Off removes the routing from Claude Code's settings and turns autostart
    off unless Codex still uses the router. A running router keeps running
    until sign-out.
  - When Claude Code's API address was set by something other than Belay
    (another gateway), the switch is greyed out and names that address;
    Belay never replaces it from the app. When routing is on but the router
    is not running, the switch warns that Claude Code cannot reach its
    model API.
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
  waiting until the router exits. This is a precaution; the hang was not
  reproduced.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- The switch has not yet been tried in a built app; installing this RC
  checks it. Turning it on or off changes the signed-in user's Claude Code
  settings.
- Claude Code sessions inside the Claude desktop app are not routed, with or
  without the switch: the app sets its own API address for them. The switch
  routes Claude Code started from a terminal.
- The other limitations listed for v0.3.0 are unchanged.

## Verification

On Windows 11, 2026-11-29, with v0.3.0-rc.5 installed and running:

- `cargo test --workspace --features router-model --no-fail-fast -j 6`:
  1741 passed, 0 failed, 4 ignored (87 test binaries). New tests: Claude
  Code and Codex routing checks, and the `router status --json` output.
- Desktop app (`desktop/src-tauri`, `cargo test --release --lib`): 32
  passed. New tests: when the switch is shown and what it reports, and the
  error line it shows from `belay`. One run in about 16 failed the existing
  `uds::tests::request_round_trips_through_transport` (an in-process socket
  round trip this release does not touch); it passed on every rerun.
- Web (`vitest`): 392 passed in 54 files, including 6 for the switch (hidden
  when unsupported or the call fails, on, Belay's error shown, another
  gateway not replaced, not-running warning). `tsc -b` and `oxlint` clean.
- `cargo clippy` on the workspace and the desktop app with `-D warnings`:
  clean.
- `belay router status` run live on the test machine reported Claude Code
  routed, Codex not, autostart on and the router running on 8788, which
  matches its setup.
- The installer build reuses an existing `web/dist`; it was rebuilt
  (`npm run build`) before building this RC's installer so the switch is in
  it.
- The gate is unchanged since v0.3.0-rc.1.
