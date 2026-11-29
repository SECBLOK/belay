# Belay v0.3.0-rc.2

Second release candidate. Keeps the router running and makes sure it runs
with belay-1. Everything in
[v0.3.0-rc.1](RELEASE_NOTES_v0.3.0-rc.1.md) still applies.

## New

- **The router starts at logon** (Windows). `belay router install --agent
  claude-code` now also turns autostart on and starts the router in the
  background when it is not running; `--no-autostart` skips both. The router
  is fail-closed, so before this a reboot or a closed terminal cut the agent
  off from its model API until someone ran `belay router serve` again.
  - `belay router serve --background` starts the router with no window and
    reports once it listens, or why it did not start. Its messages go to
    `~/.belay/router.log` (kept under 1 MB). It does nothing when a router
    already listens on the port.
  - `belay router autostart enable | disable | status`: a per-user logon
    entry (no admin rights). `disable` leaves a running router alone.
    `router uninstall` leaves autostart on, since another agent may still
    use the router, and says how to turn it off.

## Fixes

- **The router no longer drops to rules only when a pulled model cannot
  load.** With `BELAY_MODELS_DIR` pointing at a belay-1 that had no ONNX
  Runtime next to it, the router picked that copy over the installer's
  bundled one, failed to load it, and ran without belay-1.
  - ONNX Runtime is looked for next to the model, then in `ORT_DYLIB_PATH`,
    then next to the `belay` program.
  - A model folder that fails to load no longer stops the next one: the
    router tries the pulled model, then the bundled one, uses the first that
    loads, and reports each one it skipped.
  - `belay model path` says when a folder's model would be skipped for want
    of a runtime.
- The desktop app is its own cargo workspace, so the installer builds from a
  git worktree inside another checkout (in rc.1's commits, after its notes).

## Tests

- The server's host-route tests could reach a running Belay service on
  Windows: the daemon's named pipe has the same name whatever the data folder
  is, and the tests redirected only the folders. With the service installed,
  their "daemon down" cases failed and one added an egress rule to the live
  service (held in memory only, with egress off, so it had no effect). The
  tests now also point `BELAY_SOCK` at an address nothing listens on.
- rc.1's test run on Windows had also left test values in the machine's
  Belay settings (language, self-approval enforcement, scan schedule, SSH
  guard, trusted skills), from before rc.1's sandbox fix. They were moved
  aside on the test machine; anyone who ran the suite on Windows before rc.1
  should check `%ProgramData%\Belay` the same way.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- Claude Code sessions started inside the Claude desktop app are not routed:
  the app sets its own API address for them, which takes precedence over
  `~/.claude/settings.json`. Claude Code started from a terminal is routed.
  The desktop app's chat is not routed.
- Autostart is Windows-only; elsewhere, start `belay router serve
  --background` from the login session.
- Routing adds classification time to each request: 2.7 s and 5.2 s for the
  first two requests of a fresh Claude Code session on DirectML (repeated
  context blocks are then served from the session cache).
- The malware-scanner tests were skipped on the test machine because its
  real-time antivirus removes the EICAR samples.
- belay-1 rc1's model gaps are unchanged (see rc.1).

## Verification

On Windows 11, 2026-11-28, with the rc.1 Belay service installed and running:

- `cargo test --workspace --features router-model --no-fail-fast`: 1734
  passed, 0 failed, 4 ignored (87 test binaries). New tests: ONNX Runtime
  lookup order, every default model tried before rules only, the logon
  command and background arguments, and an autostart round trip through a
  throwaway registry key.
- `cargo clippy --workspace --all-targets --features router-model -- -D
  warnings`: clean.
- `router serve --background` checked live: with a router already on the
  port it starts nothing; a router that cannot start has its error logged,
  reported and exits, leaving nothing listening.
- The gate is unchanged since rc.1 (its replay and gate cases stand).
