# Belay v0.3.0-rc.4

Fourth release candidate. Fixes the two things an upgrade on Windows still
left off until the next sign-in or reboot. Everything in
[v0.3.0-rc.3](RELEASE_NOTES_v0.3.0-rc.3.md),
[v0.3.0-rc.2](RELEASE_NOTES_v0.3.0-rc.2.md) and
[v0.3.0-rc.1](RELEASE_NOTES_v0.3.0-rc.1.md) still applies.

## Fixes

- **The router comes back after an upgrade.** Found while installing rc.3
  over rc.2. The installer stops every Belay program and starts only the
  service again, so an agent routed through Belay could not reach its model
  API until the next sign-in ran the router's autostart entry. New
  `belay router autostart resume` runs that entry now when autostart is on,
  and does nothing when it is off or a router already listens. The desktop
  app runs it when it opens; the installer opens the app on its last page,
  outside the elevated installer, so the router runs as the user, as it
  does at sign-in.
- **Event-tracing detection stays on after an upgrade.** The installer
  force-closes the old service, whose real-time trace session outlives it,
  and the new service then failed to start its own ("ETW detect disabled
  ... os error 183" in `%ProgramData%\Belay\logs\daemon.log`) and ran
  without it until a reboot. The service now stops a trace session with
  Belay's name that is left over and starts a fresh one.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- The router comes back only when the desktop app opens after the install
  (the installer's last page opens it by default). Without the app, it
  comes back at the next sign-in, or with `belay router autostart resume`.
- The desktop app's unit tests build only in release on Windows: in debug
  the scanner's YARA build step overflows its stack.
- Claude Code sessions started inside the Claude desktop app are not routed
  (see rc.2). Router autostart is Windows-only.
- The malware-scanner tests were skipped on the test machine because its
  real-time antivirus removes the EICAR samples.
- belay-1 rc1's model gaps are unchanged (see rc.1).

## Verification

On Windows 11, 2026-11-29, with the rc.3 Belay service installed and running:

- `cargo test --workspace --features router-model --no-fail-fast -j 6`:
  1737 passed, 0 failed, 4 ignored (87 test binaries). New tests: a logon
  command splits into the program and its arguments; only an existing
  trace session is replaced. Built with `-j 6`, as in rc.3, because at the
  default parallelism the antivirus can hold newly compiled libraries.
- Desktop app (`desktop/src-tauri`, `cargo test --release --lib`): 30 passed.
- `cargo clippy` on the workspace and the desktop app with `-D warnings`:
  clean.
- `belay router autostart resume` checked live with the router running: it
  ran the logon entry and started no second router.
- Not yet checked live: the router coming back after an install and the
  trace-session replacement. Both run only on a real upgrade; installing
  this RC over rc.3 checks them.
- The gate is unchanged since rc.1 (its replay and gate cases stand).
